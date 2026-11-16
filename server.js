import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { createHmac } from 'node:crypto';
import pg from 'pg';
import path from 'path';
import { fileURLToPath } from 'url';

dotenv.config();
const { Pool } = pg;
const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));
// Point #12 / Hosting Stage 1: fail closed on unsafe production configuration.
const isProduction = process.env.NODE_ENV === 'production';
const allowedOrigins = (process.env.CORS_ORIGINS || '')
  .split(',').map(origin => origin.trim()).filter(Boolean);
if (isProduction) {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required in production');
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32)
    throw new Error('Production JWT_SECRET must be at least 32 characters');
  if (!allowedOrigins.length || allowedOrigins.some(origin => !/^https:\/\/[^/]+$/.test(origin)))
    throw new Error('CORS_ORIGINS must contain HTTPS origins in production');
}
// Only enable proxy trust when the deployment has a trusted reverse proxy.
if (process.env.TRUST_PROXY === '1') app.set('trust proxy', 1);
const databaseSsl = isProduction
  ? { rejectUnauthorized: true, ...(process.env.DATABASE_CA_CERT
      ? { ca: process.env.DATABASE_CA_CERT.replace(/\\n/g, '\n') } : {}) }
  : false;
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: databaseSsl,
  max: Number(process.env.PG_POOL_MAX || 5),
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});
app.disable('x-powered-by');
app.use(cors(isProduction ? {
  origin(origin, callback) {
    // Same-origin requests and non-browser clients do not send Origin.
    callback(null, !origin || allowedOrigins.includes(origin));
  }
} : {}));
app.use(express.json({limit:'1mb'}));

// Lightweight per-IP login throttling; use reverse-proxy/WAF limits as well online.
const loginAttempts = new Map();
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 20;
function limitLogin(req, res, next) {
  const now = Date.now();
  const key = req.ip || req.socket.remoteAddress || 'unknown';
  // Expire old entries opportunistically, avoiding a permanent in-memory buildup.
  if (loginAttempts.size > 2000) {
    for (const [ip, entry] of loginAttempts)
      if (now - entry.start >= LOGIN_WINDOW_MS) loginAttempts.delete(ip);
  }
  let entry = loginAttempts.get(key);
  if (!entry || now - entry.start >= LOGIN_WINDOW_MS) {
    entry = { start: now, count: 0 };
    loginAttempts.set(key, entry);
  }
  if (entry.count >= LOGIN_MAX_ATTEMPTS) {
    res.set('Retry-After', String(Math.ceil((LOGIN_WINDOW_MS - (now - entry.start)) / 1000)));
    return res.status(429).json({ ok: false, error: 'Too many login attempts. Please try again later.' });
  }
  entry.count++;
  return next();
}

// Security Stage 1: bind JWT sessions to current password and live account state.
// Password changes/resets automatically revoke previously issued tokens.
function sessionStamp(passwordHash) {
  return createHmac('sha256', process.env.JWT_SECRET)
    .update(String(passwordHash || '')).digest('hex');
}
async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ ok:false, error:'Authentication required' });
  }
  try {
    const token = jwt.verify(authHeader.slice(7).trim(), process.env.JWT_SECRET);
    if (!token.userId || !token.sessionStamp) {
      return res.status(401).json({ ok:false, error:'Please sign in again' });
    }
    const current = await pool.query(
      `SELECT u.id,u.username,u.role,u.active,u.center_id,u.password_hash,
              c.active AS center_active
       FROM users u LEFT JOIN collection_centers c ON c.id=u.center_id
       WHERE u.id=$1 LIMIT 1`, [token.userId]
    );
    const user = current.rows[0];
    if (!user || !user.active ||
        (user.center_id && user.center_active !== true) ||
        token.sessionStamp !== sessionStamp(user.password_hash)) {
      return res.status(401).json({ ok:false, error:'Session expired or account unavailable' });
    }
    req.user = {
      userId:user.id, username:user.username, role:user.role,
      centerId:user.center_id
    };
    return next();
  } catch (error) {
    if (error.name === 'JsonWebTokenError' || error.name === 'TokenExpiredError' ||
        error.name === 'NotBeforeError') {
      return res.status(401).json({ ok:false, error:'Invalid or expired session' });
    }
    console.error('Authentication verification error:', error);
    return res.status(503).json({ ok:false, error:'Session verification unavailable' });
  }
}

function allowRoles(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({
        ok: false,
        error: "Forbidden"
      });
    }

    return next();
  };
}

// ===== POINT #6: TEST MASTER PERMISSION SECURITY =====
function requirePermission(permissionKey) {
  return async (req, res, next) => {
    try {
      if (!req.user || !req.user.role) {
        return res.status(403).json({
          ok: false,
          error: "Forbidden"
        });
      }

      const permission = await pool.query(
        `SELECT 1
         FROM roles r
         JOIN role_permissions rp ON rp.role_id = r.id
         WHERE r.name = $1
           AND r.active = true
           AND rp.permission_key = $2
         LIMIT 1`,
        [req.user.role, permissionKey]
      );

      if (!permission.rowCount) {
        return res.status(403).json({
          ok: false,
          error: "Permission denied",
          permission: permissionKey
        });
      }

      return next();
    } catch (error) {
      console.error("Permission check error:", error);
      return res.status(500).json({
        ok: false,
        error: "Unable to verify permission"
      });
    }
  };
}

// POINT #12 QA: authoritative result-write permission.
// Saving requires result.entry; approving/finalizing requires result.approve.
async function requireResultWritePermission(req,res,next){
  const status=String(req.body?.status||'saved').trim().toLowerCase();
  const permissionKey=(status==='approved'||req.body?.reperform===true)?'result.approve':'result.entry';
  return requirePermission(permissionKey)(req,res,next);
}

// ===== POINT #4: AUDIT TRAIL - STAGE 1 =====
function auditRequestIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '')
    .split(',')[0].trim();

  return (
    forwarded ||
    req.ip ||
    req.socket?.remoteAddress ||
    ''
  ).slice(0, 64) || null;
}

async function writeAudit(db, req, {
  action,
  module,
  entityType = null,
  entityId = null,
  description = null,
  oldData = null,
  newData = null,
  actor = null
}) {
  try {
    const u = actor || req.user || {};

    await db.query(
      `INSERT INTO audit_logs
       (user_id, username, user_role, center_id,
        action, module, entity_type, entity_id,
        description, old_data, new_data, ip_address,
        entity, details)
       VALUES
       ($1,$2,$3,$4,$5,$6,$7,$8,$9,
        $10::jsonb,$11::jsonb,$12,$7,$13::jsonb)`,
      [
        u.userId || null,
        u.username || null,
        u.role || null,
        u.centerId || null,
        String(action || '').slice(0, 80),
        String(module || '').slice(0, 50),
        entityType ? String(entityType).slice(0, 50) : null,
        entityId != null ? String(entityId).slice(0, 100) : null,
        description ? String(description) : null,
        oldData == null ? null : JSON.stringify(oldData),
        newData == null ? null : JSON.stringify(newData),
        auditRequestIp(req),
        JSON.stringify({
          description: description || null
        })
      ]
    );
  } catch (auditError) {
    console.error('Audit log error:', auditError);
  }
}
app.post("/api/auth/login", limitLogin, async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        ok: false,
        error: "Username and password are required"
      });
    }

    const result = await pool.query(
      `SELECT
         u.id,
         u.username,
         u.password_hash,
         u.full_name,
         u.role,
         u.active,
         u.center_id,
         c.center_code,
         c.center_name
       FROM users u
       LEFT JOIN collection_centers c ON c.id = u.center_id
       WHERE LOWER(u.username) = LOWER($1)
       LIMIT 1`,
      [username.trim()]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({
        ok: false,
        error: "Invalid username or password"
      });
    }

    const user = result.rows[0];

    if (!user.active) {
      return res.status(403).json({
        ok: false,
        error: "Account is disabled"
      });
    }

    const passwordOK = await bcrypt.compare(password, user.password_hash);

    if (!passwordOK) {
      return res.status(401).json({
        ok: false,
        error: "Invalid username or password"
      });
    }

    const token = jwt.sign(
      {
        userId: user.id,
        username: user.username,
        role: user.role,
        centerId: user.center_id,
        sessionStamp: sessionStamp(user.password_hash)
      },
      process.env.JWT_SECRET,
      { expiresIn: "8h" }
    );

    await writeAudit(pool, req, {
      action: 'LOGIN',
      module: 'Authentication',
      entityType: 'user',
      entityId: user.id,
      description: 'User login successful',
      actor: {
        userId: user.id,
        username: user.username,
        role: user.role,
        centerId: user.center_id
      }
    });

    return res.json({
      ok: true,
      token,
      user: {
        id: user.id,
        username: user.username,
        fullName: user.full_name,
        role: user.role,
        centerId: user.center_id,
        centerCode: user.center_code,
        centerName: user.center_name
      }
    });

  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({
      ok: false,
      error: "Login failed"
    });
  }
});

// QA: read-only approved reference rules; fail closed on DB errors.
app.get('/api/reference-rules/approved', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT rr.parameter_id, rr.age_min_years, rr.age_max_years,
             rr.sex, rr.unit, rr.low, rr.high
      FROM public.parameter_reference_rules rr
      JOIN public.test_parameters p ON p.id = rr.parameter_id
      WHERE rr.approved = TRUE AND rr.enabled = TRUE
        AND rr.approved_at IS NOT NULL
        AND rr.interpretation_snapshot = COALESCE(p.interpretation, '')
        AND LOWER(BTRIM(rr.unit)) = LOWER(BTRIM(p.unit))
      ORDER BY rr.parameter_id, rr.age_min_years, rr.age_max_years, rr.id
    `);
    res.set('Cache-Control', 'no-store');
    return res.json({ok:true, rules:result.rows});
  } catch (error) {
    console.error('Approved reference rules query failed:', error);
    return res.status(503).json({ok:false,error:'Approved reference rules unavailable'});
  }
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT
         u.id,
         u.username,
         u.full_name,
         u.role,
         u.active,
         u.center_id,
         c.center_code,
         c.center_name
       FROM users u
       LEFT JOIN collection_centers c ON c.id = u.center_id
       WHERE u.id = $1
       LIMIT 1`,
      [req.user.userId]
    );

    if (result.rows.length === 0 || !result.rows[0].active) {
      return res.status(401).json({
        ok: false,
        error: "User account is unavailable"
      });
    }

    const user = result.rows[0];

    return res.json({
      ok: true,
      user: {
        id: user.id,
        username: user.username,
        fullName: user.full_name,
        role: user.role,
        centerId: user.center_id,
        centerCode: user.center_code,
        centerName: user.center_name
      }
    });
  } catch (error) {
    console.error("Auth me error:", error);
    return res.status(500).json({
      ok: false,
      error: "Unable to verify session"
    });
  }
});

// ===== POINT #12 QA: CURRENT USER EFFECTIVE ACCESS =====
// Returns only the authenticated user's effective role permissions and data scope.
// This powers frontend visibility; backend requirePermission remains authoritative.
app.get('/api/auth/access', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT r.data_scope,
              COALESCE(
                json_agg(rp.permission_key ORDER BY rp.permission_key)
                  FILTER (WHERE rp.permission_key IS NOT NULL),
                '[]'::json
              ) AS permissions
       FROM roles r
       LEFT JOIN role_permissions rp ON rp.role_id = r.id
       WHERE r.name = $1
         AND r.active = true
       GROUP BY r.id, r.data_scope`,
      [req.user.role]
    );

    if (!result.rowCount) {
      return res.status(403).json({ ok:false, error:'Active role profile not found' });
    }

    return res.json({
      ok:true,
      role:req.user.role,
      centerId:req.user.centerId || null,
      dataScope:result.rows[0].data_scope,
      permissions:result.rows[0].permissions || []
    });
  } catch (error) {
    console.error('Auth access error:', error);
    return res.status(500).json({ ok:false, error:'Unable to load access profile' });
  }
});

// ===== SELF-SERVICE CHANGE PASSWORD =====
// Any authenticated user may change only their own password.
// Current password is required; plain passwords are never stored or audited.
app.patch('/api/auth/change-password', requireAuth, async (req, res) => {
  try {
    const currentPassword = String(req.body?.currentPassword || '');
    const newPassword = String(req.body?.newPassword || '');

    if (!currentPassword || !newPassword) {
      return res.status(400).json({
        ok: false,
        error: 'Current password and new password are required'
      });
    }

    if (newPassword.length < 8) {
      return res.status(400).json({
        ok: false,
        error: 'New password must be at least 8 characters'
      });
    }

    if (currentPassword === newPassword) {
      return res.status(400).json({
        ok: false,
        error: 'New password must be different from current password'
      });
    }

    const result = await pool.query(
      `SELECT id, username, password_hash, active
       FROM users
       WHERE id = $1
       LIMIT 1`,
      [req.user.userId]
    );

    if (!result.rowCount || !result.rows[0].active) {
      return res.status(401).json({
        ok: false,
        error: 'User account is unavailable'
      });
    }

    const user = result.rows[0];
    const currentOK = await bcrypt.compare(currentPassword, user.password_hash);

    if (!currentOK) {
      return res.status(401).json({
        ok: false,
        error: 'Current password is incorrect'
      });
    }

    const sameAsOld = await bcrypt.compare(newPassword, user.password_hash);
    if (sameAsOld) {
      return res.status(400).json({
        ok: false,
        error: 'New password must be different from current password'
      });
    }

    const passwordHash = await bcrypt.hash(newPassword, 12);

    await pool.query(
      `UPDATE users
       SET password_hash = $2
       WHERE id = $1`,
      [req.user.userId, passwordHash]
    );

    await writeAudit(pool, req, {
      action: 'PASSWORD_CHANGE',
      module: 'Authentication',
      entityType: 'user',
      entityId: req.user.userId,
      description: `User changed own password: ${user.username}`
    });

    return res.json({
      ok: true,
      message: 'Password changed successfully. Please sign in again.'
    });
  } catch (error) {
    console.error('Change password error:', error);
    return res.status(500).json({
      ok: false,
      error: 'Unable to change password'
    });
  }
});

// ===== USERS MANAGEMENT API =====
app.get('/api/users', requireAuth, allowRoles('Main Lab Admin'), async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        u.id,
        u.username,
        u.full_name,
        u.role,
        u.active,
        u.phone,
        u.center_id,
        c.center_code,
        c.center_name,
        u.created_at
      FROM users u
      LEFT JOIN collection_centers c ON c.id = u.center_id
      ORDER BY u.id ASC
    `);

    return res.json({
      ok: true,
      users: result.rows
    });
  } catch (error) {
    console.error("Users list error:", error);
    return res.status(500).json({
      ok: false,
      error: "Unable to load users"
    });
  }
});
app.post('/api/users', requireAuth, allowRoles('Main Lab Admin'), async (req, res) => {
  try {
    const {
      username,
      password,
      fullName,
      role,
      phone,
      centerId,
      active = true
    } = req.body || {};

    const allowedRoles = [
      'Main Lab Admin',
      'Reception',
      'Lab Staff',
      'Pathologist / Approver',
      'Accounts',
      'Collection Center User'
    ];

    const cleanUsername = String(username || '').trim();
    const cleanFullName = String(fullName || '').trim();
    const cleanPassword = String(password || '');

    if (!cleanUsername || !cleanFullName || !cleanPassword || !role) {
      return res.status(400).json({
        ok: false,
        error: 'Full name, username, password and role are required'
      });
    }

    if (!allowedRoles.includes(role)) {
      return res.status(400).json({
        ok: false,
        error: 'Invalid user role'
      });
    }

    if (cleanPassword.length < 8) {
      return res.status(400).json({
        ok: false,
        error: 'Password must be at least 8 characters'
      });
    }

    const existingUser = await pool.query(
      `SELECT id
       FROM users
       WHERE LOWER(username) = LOWER($1)
       LIMIT 1`,
      [cleanUsername]
    );

    if (existingUser.rows.length > 0) {
      return res.status(409).json({
        ok: false,
        error: 'Username already exists'
      });
    }

    const passwordHash = await bcrypt.hash(cleanPassword, 12);

    const result = await pool.query(
      `INSERT INTO users
        (username, password_hash, full_name, role, active, phone, center_id)
       VALUES
        ($1, $2, $3, $4, $5, $6, $7)
       RETURNING
        id,
        username,
        full_name,
        role,
        active,
        phone,
        center_id,
        created_at`,
      [
        cleanUsername,
        passwordHash,
        cleanFullName,
        role,
        active !== false,
        phone ? String(phone).trim() : null,
        centerId || null
      ]
    );

    // ===== POINT #4: AUDIT TRAIL - STAGE 2 =====
    await writeAudit(pool, req, {
      action: 'CREATE',
      module: 'Users',
      entityType: 'user',
      entityId: result.rows[0].id,
      description: `User created: ${result.rows[0].username}`,
      newData: {
        username: result.rows[0].username,
        full_name: result.rows[0].full_name,
        role: result.rows[0].role,
        active: result.rows[0].active,
        phone: result.rows[0].phone,
        center_id: result.rows[0].center_id
      }
    });

    return res.status(201).json({
      ok: true,
      user: result.rows[0]
    });

  } catch (error) {
    console.error('Create user error:', error);

    if (error.code === '23505') {
      return res.status(409).json({
        ok: false,
        error: 'Username already exists'
      });
    }

    if (error.code === '23503') {
      return res.status(400).json({
        ok: false,
        error: 'Invalid collection center'
      });
    }

    return res.status(500).json({
      ok: false,
      error: 'Unable to create user'
    });
  }
});
// ===== UPDATE USER =====
app.patch('/api/users/:id', requireAuth, allowRoles('Main Lab Admin'), async (req, res) => {
  try {
    const userId = req.params.id;
    const {
      fullName,
      role,
      phone,
      centerId,
      active
    } = req.body || {};

    const allowedRoles = [
      'Main Lab Admin',
      'Reception',
      'Lab Staff',
      'Pathologist / Approver',
      'Accounts',
      'Collection Center User'
    ];

    // Check target user first
    const existing = await pool.query(
      `SELECT id, username, full_name, role, active, phone, center_id
       FROM users
       WHERE id = $1
       LIMIT 1`,
      [userId]
    );

    if (existing.rows.length === 0) {
      return res.status(404).json({
        ok: false,
        error: 'User not found'
      });
    }

    const targetUser = existing.rows[0];

    // Protect the logged-in Main Lab Admin from accidentally
    // disabling or demoting their own account.
    if (String(userId) === String(req.user.userId)) {
      if (active === false) {
        return res.status(400).json({
          ok: false,
          error: 'You cannot disable your own account'
        });
      }

      if (role !== undefined && role !== 'Main Lab Admin') {
        return res.status(400).json({
          ok: false,
          error: 'You cannot remove your own Main Lab Admin role'
        });
      }
    }

    if (role !== undefined && !allowedRoles.includes(role)) {
      return res.status(400).json({
        ok: false,
        error: 'Invalid user role'
      });
    }

    const cleanFullName =
      fullName !== undefined ? String(fullName).trim() : null;

    if (fullName !== undefined && !cleanFullName) {
      return res.status(400).json({
        ok: false,
        error: 'Full name cannot be empty'
      });
    }

    const result = await pool.query(
      `UPDATE users
       SET
         full_name = COALESCE($2, full_name),
         role = COALESCE($3, role),
         phone = CASE
           WHEN $4::boolean THEN $5
           ELSE phone
         END,
         center_id = CASE
           WHEN $6::boolean THEN $7
           ELSE center_id
         END,
         active = COALESCE($8, active)
       WHERE id = $1
       RETURNING
         id,
         username,
         full_name,
         role,
         active,
         phone,
         center_id`,
      [
        userId,
        cleanFullName,
        role !== undefined ? role : null,
        phone !== undefined,
        phone ? String(phone).trim() : null,
        centerId !== undefined,
        centerId || null,
        active !== undefined ? Boolean(active) : null
      ]
    );

    await writeAudit(pool, req, {
      action: 'UPDATE',
      module: 'Users',
      entityType: 'user',
      entityId: userId,
      description: `User updated: ${result.rows[0].username}`,
      oldData: targetUser,
      newData: result.rows[0]
    });

    return res.json({
      ok: true,
      user: result.rows[0]
    });

  } catch (error) {
    console.error('Update user error:', error);

    if (error.code === '23503') {
      return res.status(400).json({
        ok: false,
        error: 'Invalid collection center'
      });
    }

    return res.status(500).json({
      ok: false,
      error: 'Unable to update user'
    });
  }
});
// ===== ADMIN RESET USER PASSWORD =====
app.patch(
  '/api/users/:id/password',
  requireAuth,
  allowRoles('Main Lab Admin'),
  async (req, res) => {
    try {
      const userId = req.params.id;
      const cleanPassword = String(req.body?.password || '');

      if (cleanPassword.length < 8) {
        return res.status(400).json({
          ok: false,
          error: 'Password must be at least 8 characters'
        });
      }

      // Make sure target user exists
      const existing = await pool.query(
        `SELECT id, username
         FROM users
         WHERE id = $1
         LIMIT 1`,
        [userId]
      );

      if (existing.rows.length === 0) {
        return res.status(404).json({
          ok: false,
          error: 'User not found'
        });
      }

      // Never store the plain password
      const passwordHash = await bcrypt.hash(cleanPassword, 12);

      await pool.query(
        `UPDATE users
         SET password_hash = $2
         WHERE id = $1`,
        [userId, passwordHash]
      );

      await writeAudit(pool, req, {
        action: 'PASSWORD_RESET',
        module: 'Users',
        entityType: 'user',
        entityId: userId,
        description:
          `Password reset for user: ${existing.rows[0].username}`
      });

      return res.json({
        ok: true,
        message: 'Password reset successfully'
      });

    } catch (error) {
      console.error('Reset user password error:', error);

      return res.status(500).json({
        ok: false,
        error: 'Unable to reset password'
      });
    }
  }
);

// ===== POINT #5: ROLE PERMISSIONS API =====

// List database-backed role permission profiles.
// Main Lab Admin only.
app.get(
  '/api/role-permissions',
  requireAuth,
  allowRoles('Main Lab Admin'),
  async (req, res) => {
    try {
      const rolesResult = await pool.query(`
        SELECT
          r.id,
          r.name,
          r.data_scope,
          r.locked,
          r.active,
          r.updated_at,
          COALESCE(
            json_agg(rp.permission_key ORDER BY rp.permission_key)
              FILTER (WHERE rp.permission_key IS NOT NULL),
            '[]'::json
          ) AS permissions
        FROM roles r
        LEFT JOIN role_permissions rp ON rp.role_id = r.id
        WHERE r.active = true
        GROUP BY
          r.id,
          r.name,
          r.data_scope,
          r.locked,
          r.active,
          r.updated_at
        ORDER BY
          CASE r.name
            WHEN 'Main Lab Admin' THEN 1
            WHEN 'Reception' THEN 2
            WHEN 'Lab Staff' THEN 3
            WHEN 'Pathologist / Approver' THEN 4
            WHEN 'Accounts' THEN 5
            WHEN 'Collection Center User' THEN 6
            ELSE 99
          END,
          r.name
      `);

      return res.json({
        ok: true,
        roles: rolesResult.rows
      });
    } catch (error) {
      console.error('Role permissions list error:', error);
      return res.status(500).json({
        ok: false,
        error: 'Unable to load role permissions'
      });
    }
  }
);

// Update one database-backed role permission profile.
// Existing users.role values and authentication logic remain unchanged.
app.put(
  '/api/role-permissions/:roleId',
  requireAuth,
  allowRoles('Main Lab Admin'),
  async (req, res) => {
    const client = await pool.connect();

    try {
      await client.query('BEGIN');

      const roleId = String(req.params.roleId || '').trim();
      const dataScope = String(req.body?.dataScope || '').trim();
      const permissions = Array.isArray(req.body?.permissions)
        ? [...new Set(
            req.body.permissions
              .map(value => String(value || '').trim())
              .filter(Boolean)
          )]
        : null;

      if (!roleId) {
        const error = new Error('Role is required');
        error.httpStatus = 400;
        throw error;
      }

      if (!['Assigned Center', 'All Centers'].includes(dataScope)) {
        const error = new Error('Invalid data scope');
        error.httpStatus = 400;
        throw error;
      }

      if (!permissions) {
        const error = new Error('Permissions must be an array');
        error.httpStatus = 400;
        throw error;
      }

      const allowedPermissions = new Set([
        'patient.register',
        'invoice.manage',
        'result.entry',
        'result.approve',
        'report.view',
        'accounting.view',
        'stock.manage',
        'qc.manage',
        'testmaster.manage',
        'rates.manage',
        'centers.manage',
        'users.manage',
        'audit.view'
      ]);

      const invalidPermissions = permissions.filter(
        permission => !allowedPermissions.has(permission)
      );

      if (invalidPermissions.length) {
        const error = new Error(
          'Invalid permission: ' + invalidPermissions.join(', ')
        );
        error.httpStatus = 400;
        throw error;
      }

      // Lock only the role row. PostgreSQL does not allow
      // FOR UPDATE on an aggregate/GROUP BY query.
      const existing = await client.query(
        `SELECT
           id,
           name,
           data_scope,
           locked,
           active
         FROM roles
         WHERE id = $1
         FOR UPDATE`,
        [roleId]
      );

      if (existing.rowCount) {
        const permissionsResult = await client.query(
          `SELECT permission_key
           FROM role_permissions
           WHERE role_id = $1
           ORDER BY permission_key`,
          [roleId]
        );

        existing.rows[0].permissions =
          permissionsResult.rows.map(row => row.permission_key);
      }

      if (!existing.rowCount) {
        const error = new Error('Role not found');
        error.httpStatus = 404;
        throw error;
      }

      const currentRole = existing.rows[0];

      if (!currentRole.active) {
        const error = new Error('Inactive role cannot be changed');
        error.httpStatus = 400;
        throw error;
      }

      // Main Lab Admin is deliberately immutable.
      if (currentRole.locked || currentRole.name === 'Main Lab Admin') {
        const error = new Error('Locked role cannot be changed');
        error.httpStatus = 403;
        throw error;
      }

      await client.query(
        `UPDATE roles
         SET data_scope = $2,
             updated_at = NOW()
         WHERE id = $1`,
        [roleId, dataScope]
      );

      await client.query(
        'DELETE FROM role_permissions WHERE role_id = $1',
        [roleId]
      );

      for (const permission of permissions) {
        await client.query(
          `INSERT INTO role_permissions (role_id, permission_key)
           VALUES ($1, $2)
           ON CONFLICT (role_id, permission_key) DO NOTHING`,
          [roleId, permission]
        );
      }

      const updated = await client.query(
        `SELECT
           r.id,
           r.name,
           r.data_scope,
           r.locked,
           r.active,
           r.updated_at,
           COALESCE(
             json_agg(rp.permission_key ORDER BY rp.permission_key)
               FILTER (WHERE rp.permission_key IS NOT NULL),
             '[]'::json
           ) AS permissions
         FROM roles r
         LEFT JOIN role_permissions rp ON rp.role_id = r.id
         WHERE r.id = $1
         GROUP BY
           r.id,
           r.name,
           r.data_scope,
           r.locked,
           r.active,
           r.updated_at`,
        [roleId]
      );

      await client.query('COMMIT');

      await writeAudit(pool, req, {
        action: 'UPDATE',
        module: 'Roles & Permissions',
        entityType: 'role',
        entityId: roleId,
        description: `Role permissions updated: ${currentRole.name}`,
        oldData: {
          name: currentRole.name,
          data_scope: currentRole.data_scope,
          permissions: currentRole.permissions
        },
        newData: {
          name: updated.rows[0].name,
          data_scope: updated.rows[0].data_scope,
          permissions: updated.rows[0].permissions
        }
      });

      return res.json({
        ok: true,
        role: updated.rows[0]
      });
    } catch (error) {
      try {
        await client.query('ROLLBACK');
      } catch (_) {}

      console.error('Update role permissions error:', error);

      return res.status(error.httpStatus || 500).json({
        ok: false,
        error:
          error.httpStatus
            ? error.message
            : 'Unable to update role permissions'
      });
    } finally {
      client.release();
    }
  }
);

// ===== END POINT #5: ROLE PERMISSIONS API =====

// ===== GET COLLECTION CENTERS =====
app.get(
  '/api/collection-centers',
  requireAuth,
  allowRoles('Main Lab Admin'),
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT
           id,
           center_code,
           center_name,
           center_type,
           contact_person,
           phone,
           city,
           address,
           active,
           created_at,
           updated_at
         FROM collection_centers
         ORDER BY
           CASE WHEN center_type = 'Head Office' THEN 0 ELSE 1 END,
           center_name ASC`
      );

      return res.json({
        ok: true,
        centers: result.rows
      });

    } catch (error) {
      console.error('Get collection centers error:', error);

      return res.status(500).json({
        ok: false,
        error: 'Unable to load collection centers'
      });
    }
  }
);
// ===== CREATE COLLECTION CENTER =====
app.post(
  '/api/collection-centers',
  requireAuth,
  allowRoles('Main Lab Admin'),
  async (req, res) => {
    try {
      const {
        centerCode,
        centerName,
        centerType = 'Collection Center',
        contactPerson,
        phone,
        city,
        address,
        active = true
      } = req.body || {};

      const cleanCode = String(centerCode || '').trim().toUpperCase();
      const cleanName = String(centerName || '').trim();
      const cleanType = String(centerType || 'Collection Center').trim();

      if (!cleanCode || !cleanName) {
        return res.status(400).json({
          ok: false,
          error: 'Center code and center name are required'
        });
      }

      const allowedTypes = ['Head Office', 'Collection Center'];

      if (!allowedTypes.includes(cleanType)) {
        return res.status(400).json({
          ok: false,
          error: 'Invalid center type'
        });
      }

      const duplicate = await pool.query(
        `SELECT id
         FROM collection_centers
         WHERE LOWER(center_code) = LOWER($1)
         LIMIT 1`,
        [cleanCode]
      );

      if (duplicate.rows.length > 0) {
        return res.status(409).json({
          ok: false,
          error: 'Center code already exists'
        });
      }

      const result = await pool.query(
        `INSERT INTO collection_centers
          (center_code, center_name, center_type, contact_person,
           phone, city, address, active)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         RETURNING id, center_code, center_name, center_type,
                   contact_person, phone, city, address, active,
                   created_at, updated_at`,
        [
          cleanCode,
          cleanName,
          cleanType,
          contactPerson ? String(contactPerson).trim() : null,
          phone ? String(phone).trim() : null,
          city ? String(city).trim() : null,
          address ? String(address).trim() : null,
          Boolean(active)
        ]
      );

      await writeAudit(pool, req, {
        action: 'CREATE',
        module: 'Collection Centers',
        entityType: 'collection_center',
        entityId: result.rows[0].id,
        description:
          `Collection center created: ${result.rows[0].center_code}`,
        newData: result.rows[0]
      });

      return res.status(201).json({
        ok: true,
        center: result.rows[0]
      });

    } catch (error) {
      console.error('Create collection center error:', error);

      if (error.code === '23505') {
        return res.status(409).json({
          ok: false,
          error: 'Center code already exists'
        });
      }

      return res.status(500).json({
        ok: false,
        error: 'Unable to create collection center'
      });
    }
  }
);
// ===== UPDATE COLLECTION CENTER =====
app.patch(
  '/api/collection-centers/:id',
  requireAuth,
  allowRoles('Main Lab Admin'),
  async (req, res) => {
    try {
      const centerId = req.params.id;

      const {
        centerName,
        centerType,
        contactPerson,
        phone,
        city,
        address,
        active
      } = req.body || {};

      // Make sure collection center exists
      const existing = await pool.query(
        `SELECT id, center_code, center_name, center_type,
                contact_person, phone, city, address, active
         FROM collection_centers
         WHERE id = $1
         LIMIT 1`,
        [centerId]
      );

      if (existing.rows.length === 0) {
        return res.status(404).json({
          ok: false,
          error: 'Collection center not found'
        });
      }

      const currentCenter = existing.rows[0];

      const allowedTypes = [
        'Head Office',
        'Collection Center'
      ];

      if (
        centerType !== undefined &&
        !allowedTypes.includes(String(centerType).trim())
      ) {
        return res.status(400).json({
          ok: false,
          error: 'Invalid center type'
        });
      }

      const cleanName =
        centerName !== undefined
          ? String(centerName).trim()
          : null;

      if (centerName !== undefined && !cleanName) {
        return res.status(400).json({
          ok: false,
          error: 'Center name cannot be empty'
        });
      }

      // Protect the main Head Office from accidental disabling
      if (
        currentCenter.center_code === 'HO-001' &&
        active === false
      ) {
        return res.status(400).json({
          ok: false,
          error: 'Head Office cannot be disabled'
        });
      }

      const result = await pool.query(
        `UPDATE collection_centers
         SET
           center_name = COALESCE($2, center_name),
           center_type = COALESCE($3, center_type),

           contact_person = CASE
             WHEN $4::boolean THEN $5
             ELSE contact_person
           END,

           phone = CASE
             WHEN $6::boolean THEN $7
             ELSE phone
           END,

           city = CASE
             WHEN $8::boolean THEN $9
             ELSE city
           END,

           address = CASE
             WHEN $10::boolean THEN $11
             ELSE address
           END,

           active = COALESCE($12, active),
           updated_at = NOW()

         WHERE id = $1

         RETURNING
           id,
           center_code,
           center_name,
           center_type,
           contact_person,
           phone,
           city,
           address,
           active,
           created_at,
           updated_at`,
        [
          centerId,
          cleanName,
          centerType !== undefined
            ? String(centerType).trim()
            : null,

          contactPerson !== undefined,
          contactPerson ? String(contactPerson).trim() : null,

          phone !== undefined,
          phone ? String(phone).trim() : null,

          city !== undefined,
          city ? String(city).trim() : null,

          address !== undefined,
          address ? String(address).trim() : null,

          active !== undefined ? Boolean(active) : null
        ]
      );

      await writeAudit(pool, req, {
        action: 'UPDATE',
        module: 'Collection Centers',
        entityType: 'collection_center',
        entityId: centerId,
        description:
          `Collection center updated: ${result.rows[0].center_code}`,
        oldData: currentCenter,
        newData: result.rows[0]
      });

      return res.json({
        ok: true,
        center: result.rows[0]
      });

    } catch (error) {
      console.error('Update collection center error:', error);

      return res.status(500).json({
        ok: false,
        error: 'Unable to update collection center'
      });
    }
  }
);
app.get('/api/health', async (_req,res)=>{ try { const r=await pool.query('SELECT NOW() AS now'); res.json({ok:true,database:true,time:r.rows[0].now}); } catch(e){ res.status(503).json({ok:false,database:false,message:'Database connection failed'}); }});
// ===== POINT #3: PATIENT CENTER ISOLATION =====
app.get('/api/patients', requireAuth, async (req,res)=>{
  try {
    const q=String(req.query.q||'').trim();
    const like=`%${q}%`;
    const isMainAdmin=req.user.role==='Main Lab Admin';

    if(!isMainAdmin && !req.user.centerId){
      return res.status(403).json({error:'No collection center assigned to this user'});
    }

    const r=await pool.query(
      `SELECT id,mr_number,patient_name,title,father_husband,age,gender,phone,cnic,ref_by,registration_location,registration_at,center_id
       FROM patients
       WHERE ($1::boolean OR center_id=$2::uuid)
         AND ($3='' OR mr_number ILIKE $4 OR patient_name ILIKE $4 OR phone ILIKE $4 OR cnic ILIKE $4 OR ref_by ILIKE $4)
       ORDER BY id DESC LIMIT 100`,
      [isMainAdmin,req.user.centerId||null,q,like]
    );

    res.json(r.rows);
  } catch(e){
    console.error('Load patients error:',e);
    res.status(500).json({error:'Unable to load patients'});
  }
});

// Patient Records: server-side search and 25-row pagination; center-isolated.
app.get('/api/patient-records', requireAuth, async (req,res)=>{
  try{
    const admin=req.user.role==='Main Lab Admin';
    if(!admin && !req.user.centerId) return res.status(403).json({error:'No collection center assigned'});
    const page=Math.max(1,Math.min(100000,parseInt(req.query.page,10)||1));
    const q=String(req.query.q||'').trim().slice(0,120);
    const args=[admin,req.user.centerId||null,`%${q}%`];
    const where=`($1::boolean OR p.center_id=$2::uuid) AND ($3='%%' OR p.patient_name ILIKE $3 OR p.mr_number ILIKE $3 OR p.phone ILIKE $3 OR p.cnic ILIKE $3 OR p.ref_by ILIKE $3 OR EXISTS (SELECT 1 FROM invoices i WHERE i.patient_id=p.id AND i.invoice_no ILIKE $3))`;
    const count=await pool.query(`SELECT COUNT(*)::int AS total FROM patients p WHERE ${where}`,args);
    const total=count.rows[0].total;
    const rows=await pool.query(`SELECT p.id,p.mr_number,p.patient_name,p.title,p.father_husband,p.age,p.gender,p.phone,p.cnic,p.ref_by,p.registration_location,p.registration_at,p.center_id FROM patients p WHERE ${where} ORDER BY p.registration_at DESC NULLS LAST,p.id DESC LIMIT 25 OFFSET $4`,[...args,(page-1)*25]);
    res.json({ok:true,rows:rows.rows,total,page,pageSize:25});
  }catch(e){console.error('Patient records list:',e);res.status(500).json({error:'Unable to load patient records'});}
});

// Save patient edits in PostgreSQL (not browser-only). Keep center and original registration timestamp immutable.
app.put('/api/patients/:mr',requireAuth,requirePermission('patient.register'),async(req,res)=>{
  try{
    const oldMr=String(req.params.mr||'').trim();const p=req.body||{};
    const mr=String(p.mr||'').trim(),name=String(p.name||'').trim();
    if(!oldMr||!mr||!name||mr.length>60||name.length>200)return res.status(400).json({error:'Valid patient name and MR number required'});
    const admin=req.user.role==='Main Lab Admin';
    if(!admin&&!req.user.centerId)return res.status(403).json({error:'No collection center assigned'});
    const result=await pool.query(`UPDATE patients SET mr_number=$1,patient_name=$2,father_husband=$3,age=$4,gender=$5,phone=$6,cnic=$7,ref_by=$8,title=CASE WHEN $12::boolean THEN $13 ELSE title END WHERE mr_number=$9 AND ($10::boolean OR center_id=$11::uuid) RETURNING id,mr_number,patient_name,title,father_husband,age,gender,phone,cnic,ref_by,registration_location,registration_at`,[
      mr,name,String(p.father||'').trim()||null,String(p.age||'').trim()||null,String(p.gender||'').trim()||null,String(p.phone||'').trim()||null,String(p.cnic||'').trim()||null,String(p.doctor||'').trim()||null,oldMr,admin,req.user.centerId||null,Object.prototype.hasOwnProperty.call(p,'title'),validatedPatientTitle(p.title)
    ]);
    if(!result.rowCount)return res.status(404).json({error:'Patient not found or access denied'});
    await writeAudit(pool,req,{action:'UPDATE',module:'Patients',entityType:'patient',entityId:result.rows[0].id,description:'Patient demographics updated'});
    res.json({ok:true,patient:result.rows[0]});
  }catch(e){console.error('Patient update:',e);res.status(e.code==='23505'?409:500).json({error:e.code==='23505'?'MR Number already exists':'Unable to update patient'});}
});

// Doctor Portal: assign only NEW patients to an unambiguous active backend doctor.
 // Existing patients are intentionally never backfilled or reassigned.
async function resolveNewPatientDoctorId(db, referral) {
  const normalized = String(referral || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (!normalized) return null;
  const matches = await db.query(
    `SELECT id FROM doctors
     WHERE active = true
       AND UPPER(REGEXP_REPLACE(name, '[^A-Za-z0-9]', '', 'g')) = $1
     LIMIT 2`,
    [normalized]
  );
  return matches.rowCount === 1 ? matches.rows[0].id : null;
}

app.post('/api/patients', requireAuth, async (req,res)=>{
  const p=req.body||{};

  try {
    const requestedCenterId=p.center_id||p.centerId||null;
    const centerId=req.user.role==='Main Lab Admin'
      ? (requestedCenterId||req.user.centerId)
      : req.user.centerId;

    if(!centerId){
      return res.status(400).json({error:'A collection center is required'});
    }

    const center=await pool.query(
      `SELECT id,center_name,center_type
       FROM collection_centers
       WHERE id=$1 AND active=true
       LIMIT 1`,
      [centerId]
    );

    if(!center.rowCount){
      return res.status(400).json({error:'Invalid or inactive collection center'});
    }

    const registrationLocation=
      center.rows[0].center_type==='Head Office'
        ? 'Head Office'
        : center.rows[0].center_name;

    const newDoctorId=await resolveNewPatientDoctorId(pool,p.ref_by);
    const r=await pool.query(
      `INSERT INTO patients
       (mr_number,patient_name,father_husband,age,gender,phone,cnic,ref_by,registration_location,center_id,doctor_id,title)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
       RETURNING *`,
      [
        p.mr_number,
        p.patient_name,
        p.father_husband||null,
        p.age||null,
        p.gender||null,
        p.phone||null,
        p.cnic||null,
        p.ref_by||null,
        registrationLocation,
        centerId,
        newDoctorId,
        validatedPatientTitle(p.title)
      ]
    );

    res.status(201).json(r.rows[0]);
  } catch(e){
    console.error('Save patient error:',e);
    res.status(400).json({
      error:'Patient could not be saved',
      detail:e.code==='23505'?'MR Number already exists':undefined
    });
  }
});

// ===== POINT #6 STAGE 2B-2: TEST MASTER AUDIT =====
// Successful Test Master and Parameter mutations are recorded
// through the existing Point #4 writeAudit() helper.

// ===== POINT #6 STAGE 2B-1: TEST MASTER VALIDATION HARDENING =====

function positiveInteger(value) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : null;
}

function cleanText(value, maxLength) {
  if (value === undefined || value === null) return null;
  const v = String(value).trim();
  if (!v) return null;
  return v.slice(0, maxLength);
}

function validateSortOrder(value) {
  if (value === undefined || value === null || value === '') return 0;
  const n = Number(value);
  return Number.isInteger(n) && n >= 0 ? n : null;
}

// Website Test Directory QA: public, read-only, active tests only.
// Rates are sourced directly from Rate Master (tests.rate); no patient data.
app.get('/api/public/tests', async (req,res)=>{
  res.set('Cache-Control','no-store');
  // Explicit public-site CORS; do not broaden authenticated API CORS policy.
  const origin=req.get('Origin');
  if(origin==='https://rayyanlab.com' || origin==='https://www.rayyanlab.com'){
    res.set('Access-Control-Allow-Origin',origin);
    res.set('Vary','Origin');
  }
  try{
    const result=await pool.query(`
      SELECT code,name,department,category,sample,rate
      FROM tests
      WHERE active=true
      ORDER BY name ASC
      LIMIT 1000
    `);
    return res.json({ok:true,tests:result.rows.map(t=>({
      code:t.code,name:t.name,department:t.department,
      category:t.category,sample:t.sample,
      rate:t.rate===null?null:Number(t.rate)
    }))});
  }catch(e){
    console.error('Public test directory error:',e);
    return res.status(503).json({ok:false,error:'Test directory temporarily unavailable'});
  }
});

app.get('/api/tests', requireAuth, async (req,res)=>{
  const q=String(req.query.q||'').trim();
  const all=String(req.query.all||'')==='1';
  try {
    const r=await pool.query(
      `SELECT id,code,name,department,category,sample,rate,active,created_at
       FROM tests
       WHERE ($1='' OR name ILIKE $2 OR code ILIKE $2)
         AND ($3=true OR active=true)
       ORDER BY name
       LIMIT 500`,
      [q,`%${q}%`,all]
    );
    res.json(r.rows);
  } catch(e){
    res.status(500).json({error:'Unable to load tests'});
  }
});

app.post('/api/tests',
  requireAuth,
  requirePermission('testmaster.manage'),
  async (req,res)=>{
    const b=req.body||{};

    const code=cleanText(b.code,50);
    const name=cleanText(b.name,180);
    const department=cleanText(b.department,100);
    const category=cleanText(b.category,50)||'Routine';
    const sample=cleanText(b.sample,120);

    if(!code || !name){
      return res.status(400).json({
        error:'Test name and code are required'
      });
    }

    try{
      const r=await pool.query(
        `INSERT INTO tests
         (code,name,department,category,sample,rate)
         VALUES($1,$2,$3,$4,$5,$6)
         RETURNING *`,
        [code.toUpperCase(),name,department,category,sample,0]
      );

      await writeAudit(pool,req,{
        action:'CREATE',
        module:'Test Master',
        entityType:'test',
        entityId:r.rows[0].id,
        description:'Test created',
        newData:r.rows[0]
      });

      res.status(201).json(r.rows[0]);
    }catch(e){
      res.status(400).json({
        error:e.code==='23505'
          ? 'Test code already exists'
          : 'Unable to create test'
      });
    }
  }
);

app.put('/api/tests/:id',
  requireAuth,
  requirePermission('testmaster.manage'),
  async (req,res)=>{
    const id=positiveInteger(req.params.id);
    if(!id){
      return res.status(400).json({error:'Invalid test ID'});
    }

    const b=req.body||{};
    const code=cleanText(b.code,50);
    const name=cleanText(b.name,180);
    const department=cleanText(b.department,100);
    const category=cleanText(b.category,50)||'Routine';
    const sample=cleanText(b.sample,120);

    if(!code || !name){
      return res.status(400).json({
        error:'Test name and code are required'
      });
    }

    try{
      const old=await pool.query(
        'SELECT * FROM tests WHERE id=$1',
        [id]
      );

      if(!old.rowCount){
        return res.status(404).json({error:'Test not found'});
      }

      const r=await pool.query(
        `UPDATE tests
         SET code=$2,
             name=$3,
             department=$4,
             category=$5,
             sample=$6
         WHERE id=$1
         RETURNING *`,
        [id,code.toUpperCase(),name,department,category,sample]
      );

      await writeAudit(pool,req,{
        action:'UPDATE',
        module:'Test Master',
        entityType:'test',
        entityId:id,
        description:'Test details updated',
        oldData:old.rows[0],
        newData:r.rows[0]
      });

      res.json(r.rows[0]);
    }catch(e){
      res.status(400).json({
        error:e.code==='23505'
          ? 'Test code already exists'
          : 'Unable to update test'
      });
    }
  }
);

app.patch('/api/tests/:id',
  requireAuth,
  requirePermission('testmaster.manage'),
  async (req,res)=>{
    const id=positiveInteger(req.params.id);

    if(!id){
      return res.status(400).json({error:'Invalid test ID'});
    }

    if(typeof req.body?.active !== 'boolean'){
      return res.status(400).json({
        error:'active must be true or false'
      });
    }

    try{
      const old=await pool.query(
        'SELECT * FROM tests WHERE id=$1',
        [id]
      );

      if(!old.rowCount){
        return res.status(404).json({error:'Test not found'});
      }

      const r=await pool.query(
        `UPDATE tests
         SET active=$2
         WHERE id=$1
         RETURNING *`,
        [id,req.body.active]
      );

      await writeAudit(pool,req,{
        action:req.body.active ? 'ACTIVATE' : 'DEACTIVATE',
        module:'Test Master',
        entityType:'test',
        entityId:id,
        description:req.body.active
          ? 'Test activated'
          : 'Test deactivated',
        oldData:old.rows[0],
        newData:r.rows[0]
      });

      res.json(r.rows[0]);
    }catch(e){
      res.status(400).json({error:'Unable to update test'});
    }
  }
);


// ===== TEST MASTER SAFE DELETE V1 =====
// Permanent deletion is allowed only for a Test Master record
// that has never been used in an invoice.
//
// Historical invoice/result integrity is therefore preserved.
// Used tests must be deactivated instead of deleted.

app.delete('/api/tests/:id',
  requireAuth,
  requirePermission('testmaster.manage'),
  async (req,res)=>{
    const id=positiveInteger(req.params.id);

    if(!id){
      return res.status(400).json({
        error:'Invalid test ID'
      });
    }

    const client=await pool.connect();

    try{
      await client.query('BEGIN');

      const old=await client.query(
        `SELECT id,code,name,department,category,
                sample,rate,active,created_at
         FROM tests
         WHERE id=$1
         FOR UPDATE`,
        [id]
      );

      if(!old.rowCount){
        await client.query('ROLLBACK');

        return res.status(404).json({
          error:'Test not found'
        });
      }

      /*
        Critical historical-use guard.

        invoice_tests.test_id is the historical link between
        Test Master and patient invoices/results.

        If even one invoice uses this test, permanent deletion
        is refused. The user should Disable the test instead.
      */
      const used=await client.query(
        `SELECT 1
         FROM invoice_tests
         WHERE test_id=$1
         LIMIT 1`,
        [id]
      );

      if(used.rowCount){
        await client.query('ROLLBACK');

        return res.status(409).json({
          error:
            'This test cannot be deleted because it has already been used in a patient invoice. Disable the test instead.',
          code:'TEST_IN_USE'
        });
      }

      /*
        An unused test may still have Test Master parameters.
        Since there is no patient invoice history for this test,
        its own parameter definitions can safely be removed with it.
      */
      const parameterCount=await client.query(
        `SELECT COUNT(*)::int AS total
         FROM test_parameters
         WHERE test_id=$1`,
        [id]
      );

      await client.query(
        'DELETE FROM test_parameters WHERE test_id=$1',
        [id]
      );

      const deleted=await client.query(
        'DELETE FROM tests WHERE id=$1 RETURNING *',
        [id]
      );

      if(!deleted.rowCount){
        throw new Error('Test delete failed');
      }

      /*
        Write Audit inside the same transaction/client.
        Existing writeAudit() already supports a DB client.
      */
      await writeAudit(client,req,{
        action:'DELETE',
        module:'Test Master',
        entityType:'test',
        entityId:id,
        description:'Unused Test Master record permanently deleted',
        oldData:{
          ...deleted.rows[0],
          deleted_parameter_count:
            Number(parameterCount.rows[0]?.total || 0)
        }
      });

      await client.query('COMMIT');

      return res.json({
        ok:true,
        id,
        code:deleted.rows[0].code,
        name:deleted.rows[0].name,
        deleted_parameters:
          Number(parameterCount.rows[0]?.total || 0)
      });

    }catch(e){
      try{
        await client.query('ROLLBACK');
      }catch(_rollbackError){}

      console.error('Delete Test Master test error:',e);

      return res.status(500).json({
        error:'Unable to delete test'
      });

    }finally{
      client.release();
    }
  }
);

// ===== END TEST MASTER SAFE DELETE V1 =====


// ===== Universal Interpretation Sync: QA Stage 1 (parameter only) =====
// All authenticated users may read. Only Test Master managers may write.
function interpretationMarkupSafe(value) {
  if (typeof value !== 'string' || value.length > 30000) return false;
  // Reject active content, unknown elements, unsafe attributes and CSS.
  const tags = /<\/?([a-z][a-z0-9]*)\b([^>]*)>/gi;
  const allowed = new Set(['div','p','span','b','strong','i','em','u','br','ul','ol','li','font','sub','sup']);
  let match;
  while ((match = tags.exec(value)) !== null) {
    if (!allowed.has(match[1].toLowerCase())) return false;
    const attrs = match[2].replace(/\/\s*$/, '').trim();
    if (!attrs) continue;
    const style = attrs.match(/^style\s*=\s*(["'])(.*?)\1\s*$/i);
    const font = attrs.match(/^size\s*=\s*(["']?)([1-7])\1\s*$/i);
    if (font && match[1].toLowerCase() === 'font') continue;
    if (!style) return false;
    const declarations = style[2].split(';').map(s=>s.trim()).filter(Boolean);
    if (!declarations.length || declarations.length > 8) return false;
    for (const declaration of declarations) {
      if (!/^(?:color|background-color)\s*:\s*(?:#[0-9a-f]{3,8}|rgb\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}\s*\)|[a-z]{3,20})$/i.test(declaration) &&
          !/^font-size\s*:\s*(?:\d{1,2}(?:px|pt)|xx-small|x-small|small|medium|large|x-large|xx-large)$/i.test(declaration) &&
          !/^(?:font-weight)\s*:\s*(?:bold|normal|[1-9]00)$/i.test(declaration) &&
          !/^(?:text-align)\s*:\s*(?:left|right|center|justify)$/i.test(declaration)) return false;
    }
  }
  // No malformed angle brackets, comments, entity-encoded tags or script-like text.
  const remainder = value.replace(/<\/?[a-z][a-z0-9]*\b[^>]*>/gi, '');
  if (/[<>]/.test(remainder)) return false; // Escaped &lt; / &gt; remain text, including clinical ranges.
  return true;
}

app.get('/api/interpretations', requireAuth, async (req,res)=>{
  try {
    const r = await pool.query(`
      SELECT p.id AS parameter_id, t.code, p.parameter_name,
             COALESCE(p.interpretation,'') AS interpretation
      FROM test_parameters p JOIN tests t ON t.id=p.test_id
      ORDER BY t.code,p.sort_order,p.id`);
    return res.json({ok:true,parameters:r.rows});
  } catch(e) {
    console.error('Interpretation read error:',e);
    return res.status(500).json({ok:false,error:'Unable to load interpretations'});
  }
});

app.put('/api/interpretations/parameters/:id',requireAuth,
  requirePermission('testmaster.manage'),async(req,res)=>{
    const id=positiveInteger(req.params.id);
    const value=req.body?.interpretation;
    const expected=req.body?.expectedInterpretation;
    if(!id || !interpretationMarkupSafe(value) || !interpretationMarkupSafe(expected))
      return res.status(400).json({ok:false,error:'Invalid parameter, markup or version'});
    const client=await pool.connect();
    try {
      await client.query('BEGIN');
      const r=await client.query(`UPDATE test_parameters
        SET interpretation=$1
        WHERE id=$2 AND COALESCE(interpretation,'')=$3
        RETURNING id,test_id,parameter_name,interpretation`,[value,id,expected]);
      if(!r.rowCount){
        const exists=await client.query('SELECT id FROM test_parameters WHERE id=$1',[id]);
        await client.query('ROLLBACK');
        return res.status(exists.rowCount?409:404).json({ok:false,error:exists.rowCount?'Interpretation changed on another computer; reload before saving':'Parameter not found'});
      }
      await writeAudit(client,req,{action:'UPDATE',module:'Test Master',entityType:'test_parameter',entityId:id,
        description:'Parameter interpretation changed',oldData:{interpretation:expected},newData:{interpretation:value}});
      await client.query('COMMIT');
      return res.json({ok:true,parameter:r.rows[0]});
    }catch(e){await client.query('ROLLBACK').catch(()=>{});console.error('Interpretation save error:',e);
      return res.status(500).json({ok:false,error:'Unable to save interpretation'});
    }finally{client.release();}
});
// ===== End Universal Interpretation QA Stage 1 =====

app.get('/api/tests/:testId/parameters',
  requireAuth,
  async (req,res)=>{
    const testId=positiveInteger(req.params.testId);

    if(!testId){
      return res.status(400).json({error:'Invalid test ID'});
    }

    try{
      const r=await pool.query(
        `SELECT id,test_id,parameter_name,unit,
                ref_male,ref_female,ref_children,critical_low,critical_high,sort_order
         FROM test_parameters
         WHERE test_id=$1
         ORDER BY sort_order,id`,
        [testId]
      );
      res.json(r.rows);
    }catch(e){
      res.status(500).json({error:'Unable to load test parameters'});
    }
  }
);

app.post('/api/tests/:testId/parameters',
  requireAuth,
  requirePermission('testmaster.manage'),
  async (req,res)=>{
    const testId=positiveInteger(req.params.testId);
    if(!testId){
      return res.status(400).json({error:'Invalid test ID'});
    }

    const b=req.body||{};
    const parameterName=cleanText(b.parameter_name,180);
    const unit=cleanText(b.unit,60);
    const refMale=cleanText(b.ref_male,120);
    const refFemale=cleanText(b.ref_female,120);
    const refChildren=cleanText(b.ref_children,120);
    const criticalLow=(b.critical_low===''||b.critical_low===null||b.critical_low===undefined)?null:Number(b.critical_low);
    const criticalHigh=(b.critical_high===''||b.critical_high===null||b.critical_high===undefined)?null:Number(b.critical_high);
    const sortOrder=validateSortOrder(b.sort_order);

    if(!parameterName){
      return res.status(400).json({
        error:'Parameter name is required'
      });
    }

    if(sortOrder===null){
      return res.status(400).json({
        error:'Sort order must be a non-negative whole number'
      });
    }

    try{
      const test=await pool.query(
        'SELECT id FROM tests WHERE id=$1',
        [testId]
      );

      if(!test.rowCount){
        return res.status(404).json({error:'Test not found'});
      }

      const r=await pool.query(
        `INSERT INTO test_parameters
         (test_id,parameter_name,unit,ref_male,
          ref_female,ref_children,critical_low,critical_high,sort_order)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
         RETURNING *`,
        [
          testId,parameterName,unit,refMale,
          refFemale,refChildren,criticalLow,criticalHigh,sortOrder
        ]
      );

      await writeAudit(pool,req,{
        action:'CREATE',
        module:'Test Master',
        entityType:'test_parameter',
        entityId:r.rows[0].id,
        description:'Test parameter created',
        newData:r.rows[0]
      });

      res.status(201).json(r.rows[0]);
    }catch(e){
      res.status(400).json({
        error:e.code==='23505'
          ? 'Parameter already exists for this test'
          : 'Unable to create parameter'
      });
    }
  }
);

app.put('/api/test-parameters/:id',
  requireAuth,
  requirePermission('testmaster.manage'),
  async (req,res)=>{
    const id=positiveInteger(req.params.id);
    if(!id){
      return res.status(400).json({error:'Invalid parameter ID'});
    }

    const b=req.body||{};
    const parameterName=cleanText(b.parameter_name,180);
    const unit=cleanText(b.unit,60);
    const refMale=cleanText(b.ref_male,120);
    const refFemale=cleanText(b.ref_female,120);
    const refChildren=cleanText(b.ref_children,120);
    const criticalLow=(b.critical_low===''||b.critical_low===null||b.critical_low===undefined)?null:Number(b.critical_low);
    const criticalHigh=(b.critical_high===''||b.critical_high===null||b.critical_high===undefined)?null:Number(b.critical_high);
    const sortOrder=validateSortOrder(b.sort_order);

    if(!parameterName){
      return res.status(400).json({
        error:'Parameter name is required'
      });
    }

    if(sortOrder===null){
      return res.status(400).json({
        error:'Sort order must be a non-negative whole number'
      });
    }

    try{
      const old=await pool.query(
        'SELECT * FROM test_parameters WHERE id=$1',
        [id]
      );

      if(!old.rowCount){
        return res.status(404).json({error:'Parameter not found'});
      }

      const r=await pool.query(
        `UPDATE test_parameters
         SET parameter_name=$2,
             unit=$3,
             ref_male=$4,
             ref_female=$5,
             ref_children=$6,
             critical_low=$7,
             critical_high=$8,
             sort_order=$9
         WHERE id=$1
         RETURNING *`,
        [
          id,parameterName,unit,refMale,
          refFemale,refChildren,criticalLow,criticalHigh,sortOrder
        ]
      );

      await writeAudit(pool,req,{
        action:'UPDATE',
        module:'Test Master',
        entityType:'test_parameter',
        entityId:id,
        description:'Test parameter updated',
        oldData:old.rows[0],
        newData:r.rows[0]
      });

      res.json(r.rows[0]);
    }catch(e){
      res.status(400).json({
        error:e.code==='23505'
          ? 'Parameter already exists for this test'
          : 'Unable to update parameter'
      });
    }
  }
);

app.delete('/api/test-parameters/:id',
  requireAuth,
  requirePermission('testmaster.manage'),
  async (req,res)=>{
    const id=positiveInteger(req.params.id);
    if(!id){
      return res.status(400).json({error:'Invalid parameter ID'});
    }

    try{
      const existing=await pool.query(
        'SELECT id FROM test_parameters WHERE id=$1',
        [id]
      );

      if(!existing.rowCount){
        return res.status(404).json({error:'Parameter not found'});
      }

      const used=await pool.query(
        'SELECT 1 FROM test_results WHERE parameter_id=$1 LIMIT 1',
        [id]
      );

      if(used.rowCount){
        return res.status(409).json({
          error:'Parameter cannot be deleted because it is used in patient results'
        });
      }

      const deleted=await pool.query(
        'DELETE FROM test_parameters WHERE id=$1 RETURNING *',
        [id]
      );

      await writeAudit(pool,req,{
        action:'DELETE',
        module:'Test Master',
        entityType:'test_parameter',
        entityId:id,
        description:'Test parameter deleted',
        oldData:deleted.rows[0]
      });

      res.json({ok:true,id});
    }catch(e){
      console.error('Delete test parameter error:',e);
      res.status(400).json({error:'Unable to delete parameter'});
    }
  }
);


// ===== POINT #6 STAGE 3A: RATE MASTER API =====
// Dedicated rate changes are separated from Test Master CRUD.
// Authorization is controlled by the DB-backed rates.manage permission.

app.patch(
  '/api/tests/:id/rate',
  requireAuth,
  requirePermission('rates.manage'),
  async (req,res)=>{
    const id=positiveInteger(req.params.id);

    if(!id){
      return res.status(400).json({
        error:'Invalid test ID'
      });
    }

    // Reject missing, blank, non-numeric, Infinity and negative values.
    if(
      req.body?.rate === undefined ||
      req.body?.rate === null ||
      String(req.body.rate).trim() === ''
    ){
      return res.status(400).json({
        error:'Rate is required'
      });
    }

    const rate=Number(req.body.rate);

    if(!Number.isFinite(rate) || rate < 0){
      return res.status(400).json({
        error:'Rate must be a valid non-negative number'
      });
    }

    // PostgreSQL numeric(12,2): maximum practical value
    // before the decimal point is 9,999,999,999.
    if(rate > 9999999999.99){
      return res.status(400).json({
        error:'Rate is too large'
      });
    }

    // Enforce maximum 2 decimal places without silently accepting
    // values such as 100.999.
    const rounded=Math.round((rate + Number.EPSILON) * 100) / 100;

    if(Math.abs(rate-rounded) > 0.0000001){
      return res.status(400).json({
        error:'Rate can have maximum 2 decimal places'
      });
    }

    const client=await pool.connect();

    try{
      await client.query('BEGIN');

      const old=await client.query(
        `SELECT id,code,name,rate,active
         FROM tests
         WHERE id=$1
         FOR UPDATE`,
        [id]
      );

      if(!old.rowCount){
        await client.query('ROLLBACK');
        return res.status(404).json({
          error:'Test not found'
        });
      }

      const updated=await client.query(
        `UPDATE tests
         SET rate=$2
         WHERE id=$1
         RETURNING id,code,name,department,category,
                   sample,rate,active,created_at`,
        [id,rounded]
      );

      await writeAudit(client,req,{
        action:'UPDATE_RATE',
        module:'Rate Master',
        entityType:'test',
        entityId:id,
        description:'Test rate updated',
        oldData:{
          id:old.rows[0].id,
          code:old.rows[0].code,
          name:old.rows[0].name,
          rate:old.rows[0].rate
        },
        newData:{
          id:updated.rows[0].id,
          code:updated.rows[0].code,
          name:updated.rows[0].name,
          rate:updated.rows[0].rate
        }
      });

      await client.query('COMMIT');

      res.json(updated.rows[0]);

    }catch(e){
      try{
        await client.query('ROLLBACK');
      }catch(_rollbackError){}

      console.error('Rate Master update error:',e);

      res.status(500).json({
        error:'Unable to update test rate'
      });

    }finally{
      client.release();
    }
  }
);

// Patient honorifics: persist the selected title without inferring it from gender.
function validatedPatientTitle(value) {
  if (value === undefined || value === null || String(value).trim() === '') return null;
  const title = String(value).trim();
  if (!['Mr.', 'Mrs.', 'Miss.', 'Master', 'Baby', 'Dr.'].includes(title)) {
    const error = new Error('Invalid patient title'); error.httpStatus = 400; throw error;
  }
  return title;
}

app.post('/api/invoices', requireAuth, async (req,res)=>{
  const b=req.body||{}; const client=await pool.connect();
  try{
    await client.query('BEGIN');
    const isMainAdmin=req.user.role==='Main Lab Admin';
    const requestedCenterId=b.center_id||b.centerId||null;
    const centerId=isMainAdmin
      ? (requestedCenterId||req.user.centerId)
      : req.user.centerId;

    if(!centerId){
      throw new Error('A collection center is required');
    }

    const center=await client.query(
      `SELECT id,center_name,center_type
       FROM collection_centers
       WHERE id=$1 AND active=true
       LIMIT 1`,
      [centerId]
    );

    if(!center.rowCount){
      throw new Error('Invalid or inactive collection center');
    }

    const registrationLocation=
      center.rows[0].center_type==='Head Office'
        ? 'Head Office'
        : center.rows[0].center_name;

    let patient=await client.query(
      `SELECT id,mr_number,center_id
       FROM patients
       WHERE mr_number=$1
         AND ($2::boolean OR center_id=$3::uuid)
       FOR UPDATE`,
      [b.mr,isMainAdmin,centerId]
    );

    if(!patient.rowCount){
      const existingMR=await client.query(
        `SELECT id,center_id
         FROM patients
         WHERE mr_number=$1
         LIMIT 1`,
        [b.mr]
      );

      if(existingMR.rowCount){
        throw new Error('Patient MR belongs to another collection center');
      }

      const newDoctorId=await resolveNewPatientDoctorId(client,b.doctor);
      patient=await client.query(
        `INSERT INTO patients
         (mr_number,patient_name,father_husband,age,gender,phone,cnic,ref_by,registration_location,center_id,doctor_id,title)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
         RETURNING id,mr_number,center_id`,
        [
          b.mr,
          b.name,
          b.father||null,
          b.age||null,
          b.gender||null,
          b.phone||null,
          b.cnic||null,
          b.doctor||null,
          registrationLocation,
          centerId,
          newDoctorId,
          validatedPatientTitle(b.title)
        ]
      );
    } else {
      await client.query(
        `UPDATE patients
         SET patient_name=$2,
             father_husband=$3,
             age=$4,
             gender=$5,
             phone=$6,
             cnic=$7,
             ref_by=$8,
             registration_location=$9,
             title=CASE WHEN $10::boolean THEN $11 ELSE title END,
             updated_at=NOW()
         WHERE id=$1`,
        [
          patient.rows[0].id,
          b.name,
          b.father||null,
          b.age||null,
          b.gender||null,
          b.phone||null,
          b.cnic||null,
          b.doctor||null,
          registrationLocation,
          Object.prototype.hasOwnProperty.call(b,'title'),
          validatedPatientTitle(b.title)
        ]
      );
    }

    const patientId=patient.rows[0].id;
    let inv;
    if(b.editing_existing && b.invoice_no){
      inv=await client.query(
        `SELECT i.id,i.invoice_no,i.patient_id
         FROM invoices i
         JOIN patients p ON p.id=i.patient_id
         WHERE i.invoice_no=$1
           AND ($2::boolean OR p.center_id=$3::uuid)
         FOR UPDATE OF i`,
        [b.invoice_no,isMainAdmin,centerId]
      );

      if(!inv.rowCount){
        const existingInvoice=await client.query(
          `SELECT i.id
           FROM invoices i
           WHERE i.invoice_no=$1
           LIMIT 1`,
          [b.invoice_no]
        );

        if(existingInvoice.rowCount){
          throw new Error('Invoice belongs to another collection center');
        }

        throw new Error('Invoice not found');
      }
    }
    if(b.editing_existing && inv?.rowCount && String(inv.rows[0].patient_id)!==String(patientId)){
      throw new Error('Existing invoice patient does not match the selected MR');
    }
    if(!inv || !inv.rowCount){
      const seq=await client.query("SELECT 'INV-'||LPAD(nextval('invoice_number_seq')::text,6,'0') AS invoice_no");
      const invoiceNo=seq.rows[0].invoice_no;
      inv=await client.query(`INSERT INTO invoices(invoice_no,patient_id,gross_amount,discount_percent,discount_amount,net_amount,paid_amount,due_amount) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id,invoice_no`,[invoiceNo,patientId,b.gross||0,b.discount_percent||0,b.discount_amount||0,b.net||0,b.paid||0,b.due||0]);
    } else {
      await client.query(`UPDATE invoices SET patient_id=$2,gross_amount=$3,discount_percent=$4,discount_amount=$5,net_amount=$6,paid_amount=$7,due_amount=$8,updated_at=NOW() WHERE id=$1`,[inv.rows[0].id,patientId,b.gross||0,b.discount_percent||0,b.discount_amount||0,b.net||0,b.paid||0,b.due||0]);
    }
    const invoiceId=inv.rows[0].id, invoiceNo=inv.rows[0].invoice_no;
    // Invoice edits are authoritative: reconcile removed items in the same transaction.
    // Never erase result history, donor metadata, or an approved/saved result.
    if (b.editing_existing && inv?.rowCount) {
      if (!Array.isArray(b.items) || b.items.length === 0) {
        throw new Error('An invoice must retain at least one test');
      }
      const requestedIds = [];
      for (const item of b.items) {
        let testId = positiveInteger(item.id);
        if (!testId && item.code) {
          const match = await client.query('SELECT id FROM tests WHERE code=$1', [String(item.code).trim().toUpperCase()]);
          testId = match.rows[0]?.id;
        }
        if (!testId) throw new Error('Invalid invoice test ID/code');
        if (requestedIds.includes(testId)) throw new Error('Duplicate test in invoice is not supported');
        requestedIds.push(testId);
      }
      const existing = await client.query(
        `SELECT it.id,it.test_id,it.crossmatch_donor_details,
                EXISTS(SELECT 1 FROM test_results tr WHERE tr.invoice_test_id=it.id) AS has_results
         FROM invoice_tests it WHERE it.invoice_id=$1 FOR UPDATE OF it`, [invoiceId]
      );
      const removed = existing.rows.filter(row => !requestedIds.includes(Number(row.test_id)));
      for (const row of removed) {
        if (row.has_results || (row.crossmatch_donor_details &&
            Object.keys(row.crossmatch_donor_details).length > 0)) {
          throw new Error('Cannot remove a test with saved results or donor information. Contact authorized lab staff for correction.');
        }
      }
      for (const row of removed) {
        await client.query('DELETE FROM invoice_tests WHERE id=$1 AND invoice_id=$2', [row.id,invoiceId]);
      }
      if (removed.length) {
        await writeAudit(client,req,{
          action:'REMOVE_TEST',module:'Invoice',entityType:'invoice',entityId:invoiceId,
          description:'Unused tests removed from existing invoice',
          oldData:removed.map(row=>({invoice_test_id:row.id,test_id:row.test_id})),
          newData:{remaining_test_ids:requestedIds}
        });
      }
    }
    for(const item of (b.items||[])){
      // POINT #6 Stage 2A:
      // Invoice may reference an existing Test Master record,
      // but invoice saving must never create or modify Test Master data.
      const testId=Number(item.id)||0;
      const code=String(item.code||'').trim().slice(0,50).toUpperCase();

      let tr;

      if(testId){
        tr=await client.query(
          'SELECT id,name,rate,active FROM tests WHERE id=$1',
          [testId]
        );
      } else if(code){
        tr=await client.query(
          'SELECT id,name,rate,active FROM tests WHERE code=$1',
          [code]
        );
      } else {
        throw new Error('Invoice item Test Master ID or code is required');
      }

      if(!tr.rowCount){
        throw new Error(
          'Invoice test not found in Test Master: '+
          (testId ? 'ID '+testId : code)
        );
      }

      if(!tr.rows[0].active){
        throw new Error('Invoice test is inactive in Test Master: '+code);
      }
      const pct=Number(item.discountPercent)||0, rate=Number(item.rate)||0, damt=Number(item.discountAmount)||Number((rate*pct/100).toFixed(2)), net=Number((rate-damt).toFixed(2));
      await client.query(`INSERT INTO invoice_tests(invoice_id,test_id,rate,discount_percent,discount_amount,net_amount) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(invoice_id,test_id) DO UPDATE SET rate=EXCLUDED.rate,discount_percent=EXCLUDED.discount_percent,discount_amount=EXCLUDED.discount_amount,net_amount=EXCLUDED.net_amount`,[invoiceId,tr.rows[0].id,rate,pct,damt,net]);
    }
    await client.query('COMMIT');
    res.status(201).json({ok:true,invoice_no:invoiceNo,patient_id:patientId});
  }catch(e){await client.query('ROLLBACK'); console.error(e); res.status(400).json({error:'Invoice could not be saved',detail:e.message});}finally{client.release();}
});
app.get('/api/invoices', requireAuth, async (req,res)=>{
  try{
    const q=String(req.query.q||'').trim();
    const isMainAdmin=req.user.role==='Main Lab Admin';

    if(!isMainAdmin && !req.user.centerId){
      return res.status(403).json({
        error:'No collection center assigned to this user'
      });
    }

    const r=await pool.query(
      `SELECT i.invoice_no,
              i.gross_amount,
              i.discount_amount,
              i.net_amount,
              i.paid_amount,
              i.due_amount,
              i.created_at,
              p.mr_number,
              p.patient_name,
              p.title,
              p.phone,
              p.ref_by
       FROM invoices i
       JOIN patients p ON p.id=i.patient_id
       WHERE ($1::boolean OR p.center_id=$2::uuid)
         AND ($3='' OR
              i.invoice_no ILIKE $4 OR
              p.mr_number ILIKE $4 OR
              p.patient_name ILIKE $4 OR
              p.phone ILIKE $4)
       ORDER BY i.id DESC
       LIMIT 100`,
      [
        isMainAdmin,
        req.user.centerId||null,
        q,
        `%${q}%`
      ]
    );

    res.json(r.rows);
  }catch(e){
    console.error('Load invoices error:',e);
    res.status(500).json({
      error:'Unable to load invoices'
    });
  }
});

// Sync/CBC QA: authorized invoice snapshot, including linked Test Master records.
// Read-only; no mutation of historical invoices or results.
app.get('/api/results-center/snapshot', requireAuth, async (req,res)=>{
  try {
    const admin=req.user.role==='Main Lab Admin';
    if(!admin && !req.user.centerId) return res.status(403).json({error:'No collection center assigned'});
    const limit=Math.min(200,Math.max(1,Number.parseInt(req.query.limit,10)||100));
    const offset=Math.max(0,Number.parseInt(req.query.offset,10)||0);
    const q=String(req.query.q||'').trim();
    const r=await pool.query(`
      WITH selected AS (
        SELECT i.id, i.invoice_no, i.created_at, i.gross_amount,i.discount_percent,i.discount_amount,
               i.net_amount,i.paid_amount,i.due_amount,
               p.mr_number,p.patient_name,p.title,p.father_husband,p.age,p.gender,
               p.phone,p.cnic,p.ref_by,p.registration_location,p.registration_at
        FROM invoices i JOIN patients p ON p.id=i.patient_id
        WHERE ($1::boolean OR p.center_id=$2::uuid)
          AND ($3='' OR i.invoice_no ILIKE $4 OR p.mr_number ILIKE $4
                OR p.patient_name ILIKE $4 OR p.phone ILIKE $4)
        ORDER BY i.id DESC LIMIT $5 OFFSET $6
      )
      SELECT s.*,COALESCE((
        SELECT json_agg(json_build_object(
          'id',t.id,'code',t.code,'name',t.name,'category',t.category,'rate',it.rate,
          'invoice_test_id',it.id,'discount_percent',it.discount_percent,
          'discount_amount',it.discount_amount,'net_amount',it.net_amount,
          'status',COALESCE((SELECT CASE
            WHEN COUNT(*)=0 THEN 'pending'
            WHEN BOOL_AND(tr.status='approved') THEN 'approved'
            ELSE 'saved' END
            FROM test_results tr WHERE tr.invoice_test_id=it.id),'pending'))
          ORDER BY it.id)
        FROM invoice_tests it JOIN tests t ON t.id=it.test_id
        WHERE it.invoice_id=s.id
      ),'[]'::json) AS items
      FROM selected s ORDER BY s.id DESC`,
      [admin,req.user.centerId||null,q,`%${q}%`,limit,offset]);
    res.set('Cache-Control','no-store');
    res.json({ok:true,rows:r.rows,limit,offset,has_more:r.rows.length===limit});
  } catch(e) {
    console.error('Results Center snapshot error:',e);
    res.status(500).json({ok:false,error:'Unable to load results center snapshot'});
  }
});

// RC3: read-only registration-only patients for cross-device Results Center.
// Center scope is enforced server-side; no local browser data is trusted.
app.get('/api/results-center/uninvoiced', requireAuth, async (req,res)=>{
  try {
    const admin=req.user.role==='Main Lab Admin';
    if(!admin && !req.user.centerId)return res.status(403).json({ok:false,error:'No collection center assigned'});
    const limit=Math.min(200,Math.max(1,Number.parseInt(req.query.limit,10)||100));
    const offset=Math.max(0,Number.parseInt(req.query.offset,10)||0);
    const r=await pool.query(`
      SELECT p.mr_number,p.patient_name,p.title,p.father_husband,p.age,p.gender,
             p.phone,p.cnic,p.ref_by,p.registration_location,p.registration_at
      FROM patients p
      WHERE ($1::boolean OR p.center_id=$2::uuid)
        AND NOT EXISTS (SELECT 1 FROM invoices i WHERE i.patient_id=p.id)
      ORDER BY p.id DESC LIMIT $3 OFFSET $4`,
      [admin,req.user.centerId||null,limit,offset]);
    res.set('Cache-Control','no-store');
    res.json({ok:true,rows:r.rows,has_more:r.rows.length===limit});
  }catch(e){console.error('Uninvoiced Results Center:',e);res.status(500).json({ok:false,error:'Unable to load uninvoiced patients'});}
});

// Dashboard Stage 1: DB-authoritative Pakistan-local daily statistics; read-only.
app.get('/api/dashboard/today', requireAuth, async (req,res)=>{
  try {
    const main=req.user.role==='Main Lab Admin';
    if(!main&&!req.user.centerId)return res.status(403).json({ok:false,error:'Collection center not assigned'});
    const date=(new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Karachi',year:'numeric',month:'2-digit',day:'2-digit'})).format(new Date());
    const args=[main,req.user.centerId||null,date];
    // Registration and invoice dates are distinct: one patient can have multiple invoices.
    const p=await pool.query(`SELECT COUNT(*)::int AS total FROM patients p
      WHERE ($1::boolean OR p.center_id=$2::uuid)
      AND p.registration_at >= $3::date AND p.registration_at < ($3::date + INTERVAL '1 day')`,args);
    const i=await pool.query(`SELECT COUNT(*)::int AS total,
      COALESCE(SUM(i.paid_amount),0) AS paid,COALESCE(SUM(i.due_amount),0) AS due
      FROM invoices i JOIN patients p ON p.id=i.patient_id
      WHERE ($1::boolean OR p.center_id=$2::uuid)
      AND i.created_at >= $3::date AND i.created_at < ($3::date + INTERVAL '1 day')`,args);
    res.set('Cache-Control','no-store');
    return res.json({ok:true,date,patients:Number(p.rows[0].total),invoices:Number(i.rows[0].total),paid:Number(i.rows[0].paid),due:Number(i.rows[0].due)});
  }catch(e){console.error('Dashboard today:',e);return res.status(500).json({ok:false,error:'Unable to load today statistics'});}
});

// ===== POINT #8: ACCOUNTING MODULE - STAGE 1 DASHBOARD =====
// Read-only accounting foundation. Totals are derived from the existing
// invoices table so historical patient/invoice/report behavior is untouched.
app.get(
  '/api/accounting/dashboard',
  requireAuth,
  requirePermission('accounting.view'),
  async (req,res)=>{
    try{
      const isMainAdmin=req.user.role==='Main Lab Admin';
      if(!isMainAdmin && !req.user.centerId){
        return res.status(403).json({ok:false,error:'No collection center assigned to this user'});
      }

      const isoDate=value=>/^\d{4}-\d{2}-\d{2}$/.test(String(value||''))?String(value):null;
      const now=new Date();
      const localToday=new Date(now.getTime()-now.getTimezoneOffset()*60000).toISOString().slice(0,10);
      const from=isoDate(req.query.from)||localToday;
      const to=isoDate(req.query.to)||from;
      if(from>to) return res.status(400).json({ok:false,error:'From Date cannot be after To Date'});

      const params=[isMainAdmin,req.user.centerId||null,from,to];
      const scope=`($1::boolean OR p.center_id=$2::uuid)
                   AND i.created_at >= $3::date
                   AND i.created_at < ($4::date + INTERVAL '1 day')`;

      const summaryResult=await pool.query(
        `SELECT COUNT(*)::int AS invoice_count,
                COALESCE(SUM(i.gross_amount),0)::numeric AS gross_amount,
                COALESCE(SUM(i.discount_amount),0)::numeric AS discount_amount,
                COALESCE(SUM(i.net_amount),0)::numeric AS net_amount,
                COALESCE(SUM(i.paid_amount),0)::numeric AS paid_amount,
                COALESCE(SUM(i.due_amount),0)::numeric AS due_amount
         FROM invoices i
         JOIN patients p ON p.id=i.patient_id
         WHERE ${scope}`,
        params
      );

      const centersResult=await pool.query(
        `SELECT COALESCE(c.center_name,p.registration_location,'Unassigned') AS center_name,
                COUNT(*)::int AS invoice_count,
                COALESCE(SUM(i.gross_amount),0)::numeric AS gross_amount,
                COALESCE(SUM(i.discount_amount),0)::numeric AS discount_amount,
                COALESCE(SUM(i.net_amount),0)::numeric AS net_amount,
                COALESCE(SUM(i.paid_amount),0)::numeric AS paid_amount,
                COALESCE(SUM(i.due_amount),0)::numeric AS due_amount
         FROM invoices i
         JOIN patients p ON p.id=i.patient_id
         LEFT JOIN collection_centers c ON c.id=p.center_id
         WHERE ${scope}
         GROUP BY COALESCE(c.center_name,p.registration_location,'Unassigned')
         ORDER BY net_amount DESC, center_name ASC`,
        params
      );

      const recentResult=await pool.query(
        `SELECT i.invoice_no,
                TO_CHAR(i.created_at,'DD/MM/YYYY HH24:MI') AS invoice_date,
                p.patient_name,p.mr_number,
                COALESCE(NULLIF(BTRIM(p.ref_by),''),'SELF') AS ref_doctor,
                COALESCE(c.center_name,p.registration_location,'Unassigned') AS center_name,
                i.net_amount,i.paid_amount,i.due_amount
         FROM invoices i
         JOIN patients p ON p.id=i.patient_id
         LEFT JOIN collection_centers c ON c.id=p.center_id
         WHERE ${scope}
         ORDER BY i.created_at DESC,i.id DESC
         LIMIT 25`,
        params
      );

      return res.json({ok:true,from,to,summary:summaryResult.rows[0],centers:centersResult.rows,recent:recentResult.rows});
    }catch(error){
      console.error('Accounting dashboard error:',error);
      return res.status(500).json({ok:false,error:'Unable to load accounting dashboard'});
    }
  }
);
// ===== ACCOUNTING INVOICE LEDGER: READ-ONLY, CENTER-SCOPED =====
app.get('/api/accounting/invoices', requireAuth, requirePermission('accounting.view'), async (req,res)=>{
  try {
    const admin=req.user.role==='Main Lab Admin';
    if(!admin && !req.user.centerId) return res.status(403).json({ok:false,error:'No collection center assigned'});
    const date=v=>/^\d{4}-\d{2}-\d{2}$/.test(String(v||''))?String(v):null;
    const mode=String(req.query.mode||'all')==='dues'?'dues':'all';
    const from=date(req.query.from),to=date(req.query.to);
    if((from&&!to)||(!from&&to)|| (from&&to&&from>to)) return res.status(400).json({ok:false,error:'Invalid date range'});
    const page=Math.max(1,Math.min(100000,parseInt(req.query.page,10)||1));
    const size=50,offset=(page-1)*size;
    const q=String(req.query.q||'').trim().slice(0,100);
    const params=[admin,req.user.centerId||null,from,to,q,mode];
    const where=`($1::boolean OR p.center_id=$2::uuid)
      AND ($3::date IS NULL OR i.created_at >= $3::date)
      AND ($4::date IS NULL OR i.created_at < ($4::date + INTERVAL '1 day'))
      AND ($5='' OR i.invoice_no ILIKE '%'||$5||'%' OR p.patient_name ILIKE '%'||$5||'%' OR p.mr_number ILIKE '%'||$5||'%' OR COALESCE(p.ref_by,'') ILIKE '%'||$5||'%')
      AND ($6='all' OR COALESCE(i.due_amount,0)>0)`;
    const base=`FROM invoices i JOIN patients p ON p.id=i.patient_id LEFT JOIN collection_centers c ON c.id=p.center_id WHERE ${where}`;
    const [totals,rows]=await Promise.all([
      pool.query(`SELECT COUNT(*)::int AS total,COALESCE(SUM(i.due_amount),0)::numeric AS total_due ${base}`,params),
      pool.query(`SELECT i.invoice_no,TO_CHAR(i.created_at,'DD/MM/YYYY HH24:MI') AS invoice_date,p.patient_name,p.mr_number,
        COALESCE(NULLIF(BTRIM(p.ref_by),''),'SELF') AS ref_doctor,
        COALESCE(c.center_name,p.registration_location,'Unassigned') AS center_name,
        i.net_amount,i.paid_amount,i.due_amount ${base} ORDER BY i.created_at DESC,i.id DESC LIMIT $7 OFFSET $8`,[...params,size,offset])
    ]);
    res.set('Cache-Control','no-store');
    return res.json({ok:true,mode,page,page_size:size,total:totals.rows[0].total,total_due:totals.rows[0].total_due,rows:rows.rows});
  }catch(e){console.error('Accounting invoice ledger:',e);return res.status(500).json({ok:false,error:'Unable to load invoice ledger'});}
});
// ===== END ACCOUNTING INVOICE LEDGER =====
// ===== END POINT #8 STAGE 1 =====

// ===== POINT #3: RESULTS DATABASE + CENTER ISOLATION =====
app.get('/api/results', requireAuth, async (req,res)=>{
  try{
    const invoiceNo=String(req.query.invoice_no||'').trim();
    const isMainAdmin=req.user.role==='Main Lab Admin';

    if(!invoiceNo) return res.status(400).json({error:'Invoice number is required'});
    if(!isMainAdmin && !req.user.centerId)
      return res.status(403).json({error:'No collection center assigned to this user'});

    const access=await pool.query(
      `SELECT i.id
       FROM invoices i
       JOIN patients p ON p.id=i.patient_id
       WHERE i.invoice_no=$1
       AND ($2::boolean OR p.center_id=$3::uuid)
       LIMIT 1`,
      [invoiceNo,isMainAdmin,req.user.centerId||null]
    );

    if(!access.rowCount){
      const exists=await pool.query(
        `SELECT 1 FROM invoices WHERE invoice_no=$1 LIMIT 1`,
        [invoiceNo]
      );
      return res.status(exists.rowCount?403:404).json({
        error:exists.rowCount?'Invoice belongs to another collection center':'Invoice not found'
      });
    }

    const r=await pool.query(
      `SELECT tr.id,i.invoice_no,it.id AS invoice_test_id,it.test_id,
              tp.id AS parameter_id,tp.parameter_name,tp.unit,
              tp.ref_male,tp.ref_female,tp.ref_children,tp.sort_order,
              tr.result_value,tr.status,tr.entered_by,tr.entered_at,
              tr.approved_by,tr.approved_at,it.result_remarks,it.crossmatch_donor_details
       FROM test_results tr
       JOIN invoice_tests it ON it.id=tr.invoice_test_id
       JOIN invoices i ON i.id=it.invoice_id
       JOIN patients p ON p.id=i.patient_id
       JOIN test_parameters tp ON tp.id=tr.parameter_id
       WHERE i.invoice_no=$1
       AND ($2::boolean OR p.center_id=$3::uuid)
       ORDER BY it.id,tp.sort_order,tp.id`,
      [invoiceNo,isMainAdmin,req.user.centerId||null]
    );

    res.json({ok:true,results:r.rows});
  }catch(e){
    console.error('Load results error:',e);
    res.status(500).json({error:'Unable to load results'});
  }
});

// Donor metadata can exist even when no parameter results have been saved yet.
app.get('/api/results/:invoiceNo/crossmatch-donors', requireAuth, async (req,res)=>{
  try{
    const admin=req.user.role==='Main Lab Admin';
    if(!admin&&!req.user.centerId)return res.status(403).json({error:'No collection center assigned'});
    const r=await pool.query(
      `SELECT it.test_id,it.crossmatch_donor_details
       FROM invoice_tests it JOIN invoices i ON i.id=it.invoice_id
       JOIN patients p ON p.id=i.patient_id
       JOIN tests t ON t.id=it.test_id
       WHERE i.invoice_no=$1 AND ($2::boolean OR p.center_id=$3::uuid)
       AND (t.code ILIKE '%CROSSMATCH%' OR t.name ILIKE '%CROSSMATCH%')`,
      [req.params.invoiceNo,admin,req.user.centerId||null]);
    return res.json({ok:true,donors:r.rows});
  }catch(e){console.error('Load Crossmatch donors error:',e);return res.status(500).json({error:'Unable to load donor details'});}
});

app.put('/api/results/:invoiceNo/tests/:testId', requireAuth, requireResultWritePermission, async (req,res)=>{
  const client=await pool.connect();
  try{
    await client.query('BEGIN');

    const invoiceNo=String(req.params.invoiceNo||'').trim();
    const testId=Number(req.params.testId);
    const status=String(req.body?.status||'saved').trim().toLowerCase();
    const values=Array.isArray(req.body?.results)?req.body.results:[];
    const remarks=String(req.body?.remarks??'').trim();
    const isMainAdmin=req.user.role==='Main Lab Admin';

    if(!invoiceNo || !Number.isInteger(testId) || testId<=0)
      throw new Error('Valid invoice number and test are required');

    if(!['saved','approved'].includes(status))
      throw new Error('Invalid result status');

    if(!isMainAdmin && !req.user.centerId){
      const err=new Error('No collection center assigned to this user');
      err.httpStatus=403;
      throw err;
    }

    const it=await client.query(
      `SELECT it.id AS invoice_test_id,it.result_remarks
       FROM invoice_tests it
       JOIN invoices i ON i.id=it.invoice_id
       JOIN patients p ON p.id=i.patient_id
       WHERE i.invoice_no=$1
       AND it.test_id=$2
       AND ($3::boolean OR p.center_id=$4::uuid)
       LIMIT 1
       FOR UPDATE OF it`,
      [invoiceNo,testId,isMainAdmin,req.user.centerId||null]
    );

    if(!it.rowCount){
      const exists=await client.query(
        `SELECT 1
         FROM invoice_tests it
         JOIN invoices i ON i.id=it.invoice_id
         WHERE i.invoice_no=$1 AND it.test_id=$2
         LIMIT 1`,
        [invoiceNo,testId]
      );

      const err=new Error(
        exists.rowCount?'Result belongs to another collection center':'Invoice test not found'
      );
      err.httpStatus=exists.rowCount?403:404;
      throw err;
    }

    const invoiceTestId=it.rows[0].invoice_test_id;

    // All-test approval guard: a routine save must never undo a signed-off result.
    // Reperform is explicit, audited, and requires result.approve permission.
    const prior=await client.query(
      `SELECT parameter_id,result_value,status,approved_at
       FROM test_results WHERE invoice_test_id=$1 ORDER BY parameter_id FOR UPDATE`,
      [invoiceTestId]
    );
    const wasApproved=prior.rows.some(r=>r.status==='approved');
    const reperform=req.body?.reperform===true;
    if(wasApproved && !reperform && status==='saved'){
      const err=new Error('Approved results are locked. Use Reperform with approval permission.');
      err.httpStatus=409;throw err;
    }
    if(reperform && status!=='saved'){
      const err=new Error('Reperform must reset results to saved/pending first.');
      err.httpStatus=400;throw err;
    }

    // Crossmatch metadata is stored against this specific invoice_tests row.
    // Non-crossmatch writes never overwrite it; an omitted field preserves existing data.
    if(Object.prototype.hasOwnProperty.call(req.body||{},'crossmatchDonorDetails')){
      const test=await client.query('SELECT code,name FROM tests WHERE id=$1',[testId]);
      const isCrossmatch=test.rowCount &&
        (/CROSSMATCH/i.test(String(test.rows[0].code||'')) ||
         /CROSSMATCH/i.test(String(test.rows[0].name||'')));
      if(!isCrossmatch){
        const err=new Error('Donor details are only accepted for Crossmatch tests');
        err.httpStatus=400;
        throw err;
      }
      const raw=req.body.crossmatchDonorDetails;
      if(!raw || typeof raw!=='object' || Array.isArray(raw)){
        const err=new Error('Invalid donor details object');err.httpStatus=400;throw err;
      }
      const allowed=['Donor Name / ID','Donor Age','Donor Gender','Donor Date of Collection',
                     'HBsAg','Anti-HCV','HIV 1 & 2','VDRL'];
      const donor={};
      for(const key of allowed){
        const v=raw[key];
        if(v!==undefined && v!==null && typeof v!=='string'){
          const err=new Error('Invalid donor detail: '+key);err.httpStatus=400;throw err;
        }
        donor[key]=String(v||'').trim().slice(0,160);
      }
      if(donor['Donor Age'] && !/^(?:[0-9]{1,3}(?:\s*(?:y|yr|yrs|years))?)$/i.test(donor['Donor Age'])){
        const err=new Error('Donor age must be a valid age in years');err.httpStatus=400;throw err;
      }
      if(donor['Donor Gender'] && !['Male','Female'].includes(donor['Donor Gender'])){
        const err=new Error('Invalid donor gender');err.httpStatus=400;throw err;
      }
      if(donor['Donor Date of Collection'] && !/^\d{4}-\d{2}-\d{2}$/.test(donor['Donor Date of Collection'])){
        const err=new Error('Collection date must be YYYY-MM-DD');err.httpStatus=400;throw err;
      }
      await client.query(
        'UPDATE invoice_tests SET crossmatch_donor_details=$2::jsonb WHERE id=$1',
        [invoiceTestId,JSON.stringify(donor)]
      );
    }

    await client.query(
      'UPDATE invoice_tests SET result_remarks=$2 WHERE id=$1',
      [invoiceTestId,remarks||null]
    );

    const clean=[];
    const seen=new Set();

    for(const item of values){
      const parameterId=Number(item?.parameter_id);
      const resultValue=String(item?.result_value??'').trim();

      if(!Number.isInteger(parameterId) || parameterId<=0 || !resultValue) continue;
      if(seen.has(parameterId)) continue;
      seen.add(parameterId);

      const valid=await client.query(
        `SELECT id FROM test_parameters
         WHERE id=$1 AND test_id=$2
         LIMIT 1`,
        [parameterId,testId]
      );

      if(!valid.rowCount){
        const err=new Error('Invalid result parameter for this test');
        err.httpStatus=400;
        throw err;
      }

      clean.push({parameterId,resultValue});
    }

    // Do not silently change the contents of an already-approved report.
    // Identical approval requests are idempotent and preserve original signatures.
    if(wasApproved && !reperform && status==='approved'){
      const oldValues=new Map(prior.rows.map(r=>[String(r.parameter_id),String(r.result_value)]));
      const identical=prior.rows.length===clean.length &&
        prior.rows.every(r=>r.status==='approved' && r.approved_at!=null) &&
        clean.every(r=>oldValues.get(String(r.parameterId))===r.resultValue);
      if(!identical || remarks!==String(it.rows[0].result_remarks||'').trim()){
        const err=new Error('Approved results cannot be changed. Use Reperform before entering revised values.');
        err.httpStatus=409;throw err;
      }
      await client.query('COMMIT');
      return res.json({ok:true,invoice_no:invoiceNo,test_id:testId,
        status:'approved',remarks,saved_results:clean.length,verified:true,unchanged:true});
    }

    await client.query(
      `DELETE FROM test_results WHERE invoice_test_id=$1`,
      [invoiceTestId]
    );

    for(const item of clean){
      await client.query(
        `INSERT INTO test_results
          (invoice_test_id,parameter_id,result_value,status,entered_by,entered_at,approved_by,approved_at)
         VALUES
          ($1,$2,$3,$4,$5,NOW(),
           CASE WHEN $4::varchar='approved' THEN $5::uuid ELSE NULL END,
           CASE WHEN $4::varchar='approved' THEN NOW() ELSE NULL END)`,
        [invoiceTestId,item.parameterId,item.resultValue,status,req.user.userId]
      );
    }

    // Verify the committed state *inside the transaction* before reporting success.
    const verified=await client.query(
      `SELECT COUNT(*)::int AS total,
              COUNT(*) FILTER (WHERE status=$2)::int AS correct,
              COUNT(*) FILTER (WHERE status='approved' AND approved_at IS NOT NULL
                 AND approved_by IS NOT NULL)::int AS signed
       FROM test_results WHERE invoice_test_id=$1`,
      [invoiceTestId,status]
    );
    const v=verified.rows[0];
    if(v.total!==clean.length || v.correct!==clean.length ||
       (status==='approved' && (clean.length===0 || v.signed!==clean.length))){
      const err=new Error('Result status verification failed; transaction rolled back.');
      err.httpStatus=500;throw err;
    }
    await client.query('COMMIT');

    res.json({
      ok:true,invoice_no:invoiceNo,test_id:testId,status,remarks,
      saved_results:clean.length,verified:true
    });

  }catch(e){
    await client.query('ROLLBACK');
    console.error('Save results error:',e);

    res.status(e.httpStatus||400).json({
      error:'Results could not be saved',
      detail:e.message
    });
  }finally{
    client.release();
  }
});


// ===== AUDIT TRAIL READ API V2 =====
app.get(
  "/api/audit-logs",
  requireAuth,
  allowRoles("Main Lab Admin"),
  async (req, res) => {
    try {
      const limit = Math.min(
        Math.max(parseInt(req.query.limit, 10) || 50, 1),
        200
      );

      const offset = Math.max(
        parseInt(req.query.offset, 10) || 0,
        0
      );

      const conditions = [];
      const values = [];

      function addCondition(sql, value) {
        values.push(value);
        conditions.push(
          sql.replace("?", "$" + values.length)
        );
      }

      const user = String(req.query.user || "").trim();
      const moduleName = String(req.query.module || "").trim();
      const action = String(req.query.action || "").trim();
      const entityType = String(req.query.entityType || "").trim();
      const from = String(req.query.from || "").trim();
      const to = String(req.query.to || "").trim();
      const q = String(req.query.q || "").trim();

      if (user) {
        addCondition(
          "(username ILIKE ? OR user_role ILIKE ?)",
          "%" + user + "%"
        );
        values.push("%" + user + "%");
        conditions[conditions.length - 1] =
          "(username ILIKE $" + (values.length - 1) +
          " OR user_role ILIKE $" + values.length + ")";
      }

      if (moduleName) {
        addCondition("module = ?", moduleName);
      }

      if (action) {
        addCondition("action = ?", action);
      }

      if (entityType) {
        addCondition("entity_type = ?", entityType);
      }

      if (from) {
        addCondition("created_at >= ?::timestamptz", from);
      }

      if (to) {
        addCondition("created_at <= ?::timestamptz", to);
      }

      if (q) {
        const search = "%" + q + "%";
        values.push(search);
        const p = "$" + values.length;

        conditions.push(
          "(" +
          "COALESCE(username,'') ILIKE " + p +
          " OR COALESCE(user_role,'') ILIKE " + p +
          " OR COALESCE(module,'') ILIKE " + p +
          " OR COALESCE(action,'') ILIKE " + p +
          " OR COALESCE(entity_type,'') ILIKE " + p +
          " OR COALESCE(entity_id,'') ILIKE " + p +
          " OR COALESCE(description,'') ILIKE " + p +
          ")"
        );
      }

      const where = conditions.length
        ? " WHERE " + conditions.join(" AND ")
        : "";

      const countSql =
        "SELECT COUNT(*)::int AS total FROM audit_logs" + where;

      const countResult = await pool.query(countSql, values);

      const dataValues = [...values, limit, offset];
      const limitParam = "$" + (values.length + 1);
      const offsetParam = "$" + (values.length + 2);

      const dataSql = `
        SELECT
          id,
          user_id,
          username,
          user_role,
          center_id,
          action,
          module,
          entity_type,
          entity_id,
          description,
          old_data,
          new_data,
          ip_address,
          created_at
        FROM audit_logs
        ${where}
        ORDER BY created_at DESC, id DESC
        LIMIT ${limitParam}
        OFFSET ${offsetParam}
      `;

      const result = await pool.query(dataSql, dataValues);

      res.json({
        ok: true,
        total: countResult.rows[0]?.total || 0,
        limit,
        offset,
        logs: result.rows
      });
    } catch (err) {
      console.error("Audit read error:", err);
      res.status(500).json({
        ok: false,
        error: "Unable to load audit logs"
      });
    }
  }
);
// ===== END AUDIT TRAIL READ API V2 =====


// ===== POINT #8 PRO ACCOUNTING MODULE — STAGE 2 =====
async function ensurePoint8AccountingSchema(){
  await pool.query(`CREATE TABLE IF NOT EXISTS accounting_expenses (id BIGSERIAL PRIMARY KEY,voucher_no VARCHAR(30) UNIQUE,center_id UUID,expense_date DATE NOT NULL DEFAULT CURRENT_DATE,category VARCHAR(80) NOT NULL,payee VARCHAR(160),description TEXT,amount NUMERIC(14,2) NOT NULL CHECK(amount>=0),payment_mode VARCHAR(40) NOT NULL DEFAULT 'Cash',reference_no VARCHAR(120),created_by VARCHAR(120),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS purchase_orders (id BIGSERIAL PRIMARY KEY,po_no VARCHAR(30) UNIQUE,center_id UUID,po_date DATE NOT NULL DEFAULT CURRENT_DATE,supplier VARCHAR(180) NOT NULL,item_description TEXT NOT NULL,quantity NUMERIC(14,2) NOT NULL CHECK(quantity>0),rate NUMERIC(14,2) NOT NULL CHECK(rate>=0),total_amount NUMERIC(14,2) NOT NULL CHECK(total_amount>=0),status VARCHAR(30) NOT NULL DEFAULT 'Draft',notes TEXT,created_by VARCHAR(120),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS doctor_payments (id BIGSERIAL PRIMARY KEY,payment_no VARCHAR(30) UNIQUE,center_id UUID,doctor_name VARCHAR(180) NOT NULL,amount NUMERIC(14,2) NOT NULL CHECK(amount>0),payment_mode VARCHAR(40) NOT NULL DEFAULT 'Cash',reference_no VARCHAR(120),payment_date DATE NOT NULL DEFAULT CURRENT_DATE,created_by VARCHAR(120),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS doctor_commission_settings (id BIGSERIAL PRIMARY KEY,center_id UUID,doctor_name VARCHAR(180) NOT NULL,commission_percent NUMERIC(7,3) NOT NULL DEFAULT 0 CHECK(commission_percent>=0 AND commission_percent<=100),updated_by VARCHAR(120),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS uq_doctor_commission_center_name ON doctor_commission_settings (COALESCE(center_id,'00000000-0000-0000-0000-000000000000'::uuid),LOWER(TRIM(doctor_name)))`);
}
function accDate(v){return /^\d{4}-\d{2}-\d{2}$/.test(String(v||''))?String(v):null}
function accScope(req,alias='x'){const main=req.user.role==='Main Lab Admin';return {main,center:req.user.centerId||null,sql:`($1::boolean OR ${alias}.center_id=$2::uuid)`}}
app.get('/api/accounting/expenses',requireAuth,requirePermission('accounting.view'),async(req,res)=>{try{const sc=accScope(req,'e'),from=accDate(req.query.from)||'2000-01-01',to=accDate(req.query.to)||'2999-12-31';const r=await pool.query(`SELECT id,voucher_no,TO_CHAR(expense_date,'DD/MM/YYYY') expense_date,category,payee,description,amount,payment_mode,reference_no,created_at FROM accounting_expenses e WHERE ${sc.sql} AND expense_date BETWEEN $3::date AND $4::date ORDER BY expense_date DESC,id DESC`,[sc.main,sc.center,from,to]);res.json({ok:true,rows:r.rows})}catch(e){console.error('Load expenses:',e);res.status(500).json({error:'Unable to load expenses'})}});
app.post('/api/accounting/expenses',requireAuth,requirePermission('accounting.view'),async(req,res)=>{const b=req.body||{},a=Number(b.amount);if(!b.category||!(a>0))return res.status(400).json({error:'Category and valid amount are required'});try{const seq=await pool.query(`SELECT nextval(pg_get_serial_sequence('accounting_expenses','id')) AS id`),id=seq.rows[0].id,v='EXP-'+String(id).padStart(6,'0');const r=await pool.query(`INSERT INTO accounting_expenses(id,voucher_no,center_id,expense_date,category,payee,description,amount,payment_mode,reference_no,created_by) VALUES($1,$2,$3,COALESCE($4::date,CURRENT_DATE),$5,$6,$7,$8,$9,$10,$11) RETURNING *,TO_CHAR(expense_date,'DD/MM/YYYY') expense_date`,[id,v,req.user.centerId||null,accDate(b.expense_date),String(b.category).slice(0,80),String(b.payee||'').slice(0,160)||null,String(b.description||'').slice(0,1000)||null,a,String(b.payment_mode||'Cash').slice(0,40),String(b.reference_no||'').slice(0,120)||null,req.user.username||null]);await writeAudit(pool,req,{action:'CREATE',module:'Accounting',entityType:'expense',entityId:id,description:`Expense ${v} created`,newData:r.rows[0]});res.json({ok:true,row:r.rows[0]})}catch(e){console.error('Save expense:',e);res.status(500).json({error:'Unable to save expense',detail:e.message})}});
app.get('/api/accounting/purchase-orders',requireAuth,requirePermission('accounting.view'),async(req,res)=>{try{const sc=accScope(req,'p');const r=await pool.query(`SELECT id,po_no,TO_CHAR(po_date,'DD/MM/YYYY') po_date,supplier,item_description,quantity,rate,total_amount,status,notes FROM purchase_orders p WHERE ${sc.sql} ORDER BY po_date DESC,id DESC LIMIT 250`,[sc.main,sc.center]);res.json({ok:true,rows:r.rows})}catch(e){console.error('Load POs:',e);res.status(500).json({error:'Unable to load purchase orders'})}});
app.post('/api/accounting/purchase-orders',requireAuth,requirePermission('accounting.view'),async(req,res)=>{const b=req.body||{},q=Number(b.quantity),rate=Number(b.rate);if(!String(b.supplier||'').trim()||!String(b.item_description||'').trim()||!(q>0)||!(rate>=0))return res.status(400).json({error:'Supplier, item, quantity and valid rate are required'});try{const seq=await pool.query(`SELECT nextval(pg_get_serial_sequence('purchase_orders','id')) AS id`),id=seq.rows[0].id,no='PO-'+String(id).padStart(6,'0'),total=Math.round(q*rate*100)/100;const r=await pool.query(`INSERT INTO purchase_orders(id,po_no,center_id,po_date,supplier,item_description,quantity,rate,total_amount,status,notes,created_by) VALUES($1,$2,$3,COALESCE($4::date,CURRENT_DATE),$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *,TO_CHAR(po_date,'DD/MM/YYYY') po_date`,[id,no,req.user.centerId||null,accDate(b.po_date),String(b.supplier).trim().slice(0,180),String(b.item_description).trim().slice(0,1000),q,rate,total,String(b.status||'Draft').slice(0,30),String(b.notes||'').slice(0,1000)||null,req.user.username||null]);await writeAudit(pool,req,{action:'CREATE',module:'Accounting',entityType:'purchase_order',entityId:id,description:`Purchase order ${no} created`,newData:r.rows[0]});res.json({ok:true,row:r.rows[0]})}catch(e){console.error('Save PO:',e);res.status(500).json({error:'Unable to save purchase order',detail:e.message})}});
app.get('/api/accounting/doctors',requireAuth,requirePermission('accounting.view'),async(req,res)=>{try{const main=req.user.role==='Main Lab Admin',center=req.user.centerId||null;const r=await pool.query(`SELECT DISTINCT TRIM(p.ref_by) doctor_name FROM patients p WHERE COALESCE(TRIM(p.ref_by),'')<>'' AND ($1::boolean OR p.center_id=$2::uuid) ORDER BY doctor_name`,[main,center]);res.json({ok:true,rows:r.rows})}catch(e){console.error('Load doctors:',e);res.status(500).json({error:'Unable to load doctors'})}});
app.get('/api/accounting/doctor-billing',requireAuth,requirePermission('accounting.view'),async(req,res)=>{try{const main=req.user.role==='Main Lab Admin',center=req.user.centerId||null,from=accDate(req.query.from)||'2000-01-01',to=accDate(req.query.to)||'2999-12-31';const r=await pool.query(`SELECT TRIM(p.ref_by) doctor_name,COUNT(DISTINCT p.id)::int patient_count,COUNT(DISTINCT i.id)::int invoice_count,COALESCE(SUM(i.gross_amount),0) gross_amount,COALESCE(SUM(i.discount_amount),0) discount_amount,COALESCE(SUM(i.net_amount),0) net_amount,COALESCE((SELECT dcs.commission_percent FROM doctor_commission_settings dcs WHERE LOWER(TRIM(dcs.doctor_name))=LOWER(TRIM(p.ref_by)) AND (($1::boolean AND dcs.center_id IS NULL) OR (NOT $1::boolean AND dcs.center_id=$2::uuid)) ORDER BY dcs.id DESC LIMIT 1),0) commission_percent,COALESCE((SELECT SUM(dp.amount) FROM doctor_payments dp WHERE LOWER(TRIM(dp.doctor_name))=LOWER(TRIM(p.ref_by)) AND ($1::boolean OR dp.center_id=$2::uuid) AND dp.payment_date BETWEEN $3::date AND $4::date),0) doctor_paid FROM invoices i JOIN patients p ON p.id=i.patient_id WHERE ($1::boolean OR p.center_id=$2::uuid) AND i.created_at >= $3::date AND i.created_at < ($4::date+INTERVAL '1 day') AND COALESCE(TRIM(p.ref_by),'')<>'' GROUP BY p.ref_by ORDER BY net_amount DESC`,[main,center,from,to]);const rows=r.rows.map(x=>{const payable=Number(x.net_amount||0)*Number(x.commission_percent||0)/100,paid=Number(x.doctor_paid||0);return {...x,doctor_payable:Number(payable.toFixed(2)),balance_payable:Number((payable-paid).toFixed(2))}});res.json({ok:true,from,to,rows})}catch(e){console.error('Doctor billing:',e);res.status(500).json({error:'Unable to load doctor billing',detail:e.message})}});
app.get('/api/accounting/doctor-billing/detail',requireAuth,requirePermission('accounting.view'),async(req,res)=>{try{const doctor=String(req.query.doctor||'').trim(),from=accDate(req.query.from)||'2000-01-01',to=accDate(req.query.to)||'2999-12-31',main=req.user.role==='Main Lab Admin',center=req.user.centerId||null;if(!doctor)return res.status(400).json({error:'Doctor is required'});const r=await pool.query(`SELECT i.id AS invoice_id,i.invoice_no,TO_CHAR(i.created_at,'DD/MM/YYYY') invoice_date,p.mr_number,p.patient_name,i.gross_amount,i.discount_amount,i.net_amount,i.paid_amount,i.due_amount,t.name AS test_name,it.rate AS test_rate,it.discount_amount AS test_discount,it.net_amount AS test_net FROM invoices i JOIN patients p ON p.id=i.patient_id LEFT JOIN invoice_tests it ON it.invoice_id=i.id LEFT JOIN tests t ON t.id=it.test_id WHERE ($1::boolean OR p.center_id=$2::uuid) AND LOWER(TRIM(p.ref_by))=LOWER(TRIM($3)) AND i.created_at >= $4::date AND i.created_at < ($5::date+INTERVAL '1 day') ORDER BY i.created_at,i.id,it.id`,[main,center,doctor,from,to]);const pctRow=await pool.query(`SELECT COALESCE((SELECT dcs.commission_percent FROM doctor_commission_settings dcs WHERE LOWER(TRIM(dcs.doctor_name))=LOWER(TRIM($1)) AND (($2::boolean AND dcs.center_id IS NULL) OR (NOT $2::boolean AND dcs.center_id=$3::uuid)) ORDER BY dcs.id DESC LIMIT 1),0) AS commission_percent`,[doctor,main,center]);const pct=Number(pctRow.rows[0]?.commission_percent||0);const rows=r.rows.map(x=>({...x,commission_percent:pct,doctor_share:Number((Number(x.test_net||0)*pct/100).toFixed(2))}));res.json({ok:true,doctor,from,to,commission_percent:pct,rows})}catch(e){console.error('Doctor detail:',e);res.status(500).json({error:'Unable to load doctor patient detail'})}});
app.put('/api/accounting/doctor-commission',requireAuth,requirePermission('accounting.view'),async(req,res)=>{try{const doctor=String(req.body?.doctor_name||'').trim(),pct=Number(req.body?.commission_percent);if(!doctor||!Number.isFinite(pct)||pct<0||pct>100)return res.status(400).json({error:'Doctor and percentage from 0 to 100 are required'});const center=req.user.role==='Main Lab Admin'?null:(req.user.centerId||null);const existing=await pool.query(`SELECT id FROM doctor_commission_settings WHERE COALESCE(center_id,'00000000-0000-0000-0000-000000000000'::uuid)=COALESCE($1::uuid,'00000000-0000-0000-0000-000000000000'::uuid) AND LOWER(TRIM(doctor_name))=LOWER(TRIM($2)) LIMIT 1`,[center,doctor]);let r;if(existing.rowCount){r=await pool.query(`UPDATE doctor_commission_settings SET commission_percent=$2,updated_by=$3,updated_at=NOW() WHERE id=$1 RETURNING *`,[existing.rows[0].id,pct,req.user.username||null])}else{r=await pool.query(`INSERT INTO doctor_commission_settings(center_id,doctor_name,commission_percent,updated_by) VALUES($1,$2,$3,$4) RETURNING *`,[center,doctor.slice(0,180),pct,req.user.username||null])}res.json({ok:true,row:r.rows[0]})}catch(e){console.error('Doctor commission:',e);res.status(500).json({error:'Unable to save doctor percentage',detail:e.message})}});
app.post('/api/accounting/doctor-payments',requireAuth,requirePermission('accounting.view'),async(req,res)=>{const b=req.body||{},a=Number(b.amount),n=String(b.doctor_name||'').trim();if(!n||!(a>0))return res.status(400).json({error:'Doctor name and valid amount are required'});try{const seq=await pool.query(`SELECT nextval(pg_get_serial_sequence('doctor_payments','id')) AS id`),id=seq.rows[0].id,no='DP-'+String(id).padStart(6,'0');const r=await pool.query(`INSERT INTO doctor_payments(id,payment_no,center_id,doctor_name,amount,payment_mode,reference_no,payment_date,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,COALESCE($8::date,CURRENT_DATE),$9) RETURNING *,TO_CHAR(payment_date,'DD/MM/YYYY') payment_date`,[id,no,req.user.centerId||null,n.slice(0,180),a,String(b.payment_mode||'Cash').slice(0,40),String(b.reference_no||'').slice(0,120)||null,accDate(b.payment_date),req.user.username||null]);await writeAudit(pool,req,{action:'CREATE',module:'Accounting',entityType:'doctor_payment',entityId:id,description:`Doctor payment ${no} created`,newData:r.rows[0]});res.json({ok:true,row:r.rows[0]})}catch(e){console.error('Save doctor payment:',e);res.status(500).json({error:'Unable to save doctor payment',detail:e.message})}});
// ===== END POINT #8 PRO ACCOUNTING MODULE =====


// ===== POINT #11 REPORTS — DAILY SUMMARY PRO / FINANCIAL CONSISTENCY =====
// Reporting rule: invoice header amounts remain authoritative when populated.
// For legacy invoices whose header Gross/Discount/Net are all zero, reports fall back
// to the saved invoice_tests line values. Paid/Due are never guessed from test values.
function reportRange(req){
  const valid=v=>/^\d{4}-\d{2}-\d{2}$/.test(String(v||''))?String(v):null;
  const now=new Date(),today=new Date(now.getTime()-now.getTimezoneOffset()*60000).toISOString().slice(0,10);
  const from=valid(req.query.from)||today,to=valid(req.query.to)||from;
  if(from>to){const e=new Error('From Date cannot be after To Date');e.httpStatus=400;throw e}
  return {from,to,main:req.user.role==='Main Lab Admin',center:req.user.centerId||null};
}
const reportInvoiceCte=`
  WITH line_totals AS (
    SELECT it.invoice_id,
           COALESCE(SUM(it.rate),0)::numeric line_gross,
           COALESCE(SUM(it.discount_amount),0)::numeric line_discount,
           COALESCE(SUM(it.net_amount),0)::numeric line_net,
           COUNT(it.id)::int line_test_count
    FROM invoice_tests it
    GROUP BY it.invoice_id
  ), report_invoices AS (
    SELECT i.id,i.invoice_no,i.patient_id,i.created_at,
           CASE WHEN COALESCE(i.gross_amount,0)=0 AND COALESCE(i.discount_amount,0)=0 AND COALESCE(i.net_amount,0)=0 AND COALESCE(lt.line_gross,0)<>0 THEN lt.line_gross ELSE COALESCE(i.gross_amount,0) END::numeric report_gross,
           CASE WHEN COALESCE(i.gross_amount,0)=0 AND COALESCE(i.discount_amount,0)=0 AND COALESCE(i.net_amount,0)=0 AND COALESCE(lt.line_gross,0)<>0 THEN lt.line_discount ELSE COALESCE(i.discount_amount,0) END::numeric report_discount,
           CASE WHEN COALESCE(i.gross_amount,0)=0 AND COALESCE(i.discount_amount,0)=0 AND COALESCE(i.net_amount,0)=0 AND COALESCE(lt.line_gross,0)<>0 THEN lt.line_net ELSE COALESCE(i.net_amount,0) END::numeric report_net,
           COALESCE(i.paid_amount,0)::numeric report_paid,
           COALESCE(i.due_amount,0)::numeric report_due,
           COALESCE(lt.line_test_count,0)::int line_test_count,
           (COALESCE(i.gross_amount,0)=0 AND COALESCE(i.discount_amount,0)=0 AND COALESCE(i.net_amount,0)=0 AND COALESCE(lt.line_gross,0)<>0) legacy_line_fallback
    FROM invoices i LEFT JOIN line_totals lt ON lt.invoice_id=i.id
  )`;

app.get('/api/reports/daily-summary',requireAuth,requirePermission('report.view'),async(req,res)=>{
  try{
    const {from,to,main,center}=reportRange(req);
    if(!main&&!center)return res.status(403).json({ok:false,error:'No collection center assigned to this user'});
    const p=[main,center,from,to],scope=`($1::boolean OR pt.center_id=$2::uuid) AND ri.created_at >= $3::date AND ri.created_at < ($4::date + INTERVAL '1 day')`;
    const [financial,registered,centers,doctors,recent]=await Promise.all([
      pool.query(`${reportInvoiceCte} SELECT COUNT(*)::int invoice_count,COALESCE(SUM(ri.report_gross),0)::numeric gross_amount,COALESCE(SUM(ri.report_discount),0)::numeric discount_amount,COALESCE(SUM(ri.report_net),0)::numeric net_amount,COALESCE(SUM(ri.report_paid),0)::numeric paid_amount,COALESCE(SUM(ri.report_due),0)::numeric due_amount,COALESCE(AVG(ri.report_net),0)::numeric average_invoice,COALESCE(SUM(ri.line_test_count),0)::int test_count,COUNT(*) FILTER(WHERE ri.legacy_line_fallback)::int legacy_fallback_invoices FROM report_invoices ri JOIN patients pt ON pt.id=ri.patient_id WHERE ${scope}`,p),
      pool.query(`${reportInvoiceCte} SELECT COUNT(DISTINCT ri.patient_id)::int registered_patients FROM report_invoices ri JOIN patients pt ON pt.id=ri.patient_id WHERE ${scope}`,p),
      pool.query(`${reportInvoiceCte} SELECT COALESCE(c.center_name,pt.registration_location,'Unassigned') center_name,COUNT(*)::int invoice_count,COALESCE(SUM(ri.report_net),0)::numeric net_amount,COALESCE(SUM(ri.report_paid),0)::numeric paid_amount,COALESCE(SUM(ri.report_due),0)::numeric due_amount FROM report_invoices ri JOIN patients pt ON pt.id=ri.patient_id LEFT JOIN collection_centers c ON c.id=pt.center_id WHERE ${scope} GROUP BY COALESCE(c.center_name,pt.registration_location,'Unassigned') ORDER BY net_amount DESC,center_name`,p),
      pool.query(`${reportInvoiceCte} SELECT COALESCE(NULLIF(TRIM(pt.ref_by),''),'Walk-in / Direct') doctor_name,COUNT(DISTINCT pt.id)::int patient_count,COUNT(DISTINCT ri.id)::int invoice_count,COALESCE(SUM(ri.report_net),0)::numeric net_amount FROM report_invoices ri JOIN patients pt ON pt.id=ri.patient_id WHERE ${scope} GROUP BY COALESCE(NULLIF(TRIM(pt.ref_by),''),'Walk-in / Direct') ORDER BY net_amount DESC,doctor_name LIMIT 20`,p),
      pool.query(`${reportInvoiceCte} SELECT TO_CHAR(ri.created_at,'DD/MM/YYYY HH24:MI') invoice_date,ri.invoice_no,pt.patient_name,pt.mr_number,NULLIF(TRIM(pt.ref_by),'') doctor_name,ri.line_test_count test_count,ri.report_net net_amount,ri.report_paid paid_amount,ri.report_due due_amount,ri.legacy_line_fallback FROM report_invoices ri JOIN patients pt ON pt.id=ri.patient_id WHERE ${scope} ORDER BY ri.created_at DESC,ri.id DESC LIMIT 50`,p)
    ]);
    const f=financial.rows[0]||{};
    res.json({ok:true,from,to,summary:{...f,registered_patients:registered.rows[0]?.registered_patients||0,test_count:f.test_count||0},centers:centers.rows,doctors:doctors.rows,recent:recent.rows,financial_note:Number(f.legacy_fallback_invoices||0)>0?'Legacy invoices with zero header totals are valued from their saved test lines. Paid and Due remain the recorded invoice values.':null});
  }catch(e){console.error('Daily summary report:',e);res.status(e.httpStatus||500).json({ok:false,error:e.httpStatus?e.message:'Unable to load Daily Summary',detail:e.message})}
});
// ===== END POINT #11 DAILY SUMMARY PRO =====

// ===== POINT #11 REPORTS — ALL REPORTS PRO =====
app.get('/api/reports/payment-history',requireAuth,requirePermission('report.view'),async(req,res)=>{try{const {from,to,main,center}=reportRange(req);if(!main&&!center)return res.status(403).json({ok:false,error:'No collection center assigned to this user'});const args=[main,center,from,to];const where=`($1::boolean OR p.center_id=$2::uuid) AND ri.created_at >= $3::date AND ri.created_at < ($4::date+INTERVAL '1 day')`;const r=await pool.query(`${reportInvoiceCte} SELECT TO_CHAR(ri.created_at,'DD/MM/YYYY HH24:MI') invoice_date,ri.invoice_no,p.mr_number,p.patient_name,COALESCE(NULLIF(TRIM(p.ref_by),''),'Walk-in / Direct') doctor_name,ri.report_net net_amount,ri.report_paid paid_amount,ri.report_due due_amount,ri.legacy_line_fallback,CASE WHEN ri.report_due<=0 AND ri.report_paid>=ri.report_net AND ri.report_net>0 THEN 'PAID' WHEN ri.report_paid>0 AND ri.report_due>0 THEN 'PARTIAL' WHEN ri.report_due>0 THEN 'DUE' WHEN ri.report_net>0 AND ri.report_paid=0 AND ri.report_due=0 THEN 'UNRECORDED' ELSE 'PAID' END payment_status FROM report_invoices ri JOIN patients p ON p.id=ri.patient_id WHERE ${where} ORDER BY ri.created_at DESC,ri.id DESC`,args);const sum=await pool.query(`${reportInvoiceCte} SELECT COUNT(*)::int invoice_count,COALESCE(SUM(ri.report_net),0)::numeric net_amount,COALESCE(SUM(ri.report_paid),0)::numeric paid_amount,COALESCE(SUM(ri.report_due),0)::numeric due_amount,COUNT(*) FILTER(WHERE ri.legacy_line_fallback)::int legacy_fallback_invoices FROM report_invoices ri JOIN patients p ON p.id=ri.patient_id WHERE ${where}`,args);const sm=sum.rows[0];res.json({ok:true,from,to,summary:sm,rows:r.rows,note:Number(sm?.legacy_fallback_invoices||0)>0?'Legacy zero-total invoices are valued from saved test lines; payment values are shown only as recorded.':null})}catch(e){console.error('Payment history report:',e);res.status(e.httpStatus||500).json({ok:false,error:e.httpStatus?e.message:'Unable to load Payment History',detail:e.message})}});
app.get('/api/reports/test-count',requireAuth,requirePermission('report.view'),async(req,res)=>{try{const {from,to,main,center}=reportRange(req);const r=await pool.query(`SELECT t.code,t.name,t.category,COUNT(it.id)::int test_count,COALESCE(SUM(it.net_amount),0)::numeric net_amount FROM invoice_tests it JOIN invoices i ON i.id=it.invoice_id JOIN patients p ON p.id=i.patient_id JOIN tests t ON t.id=it.test_id WHERE ($1::boolean OR p.center_id=$2::uuid) AND i.created_at >= $3::date AND i.created_at < ($4::date+INTERVAL '1 day') GROUP BY t.id,t.code,t.name,t.category ORDER BY test_count DESC,t.name`,[main,center,from,to]);const total=r.rows.reduce((a,x)=>a+Number(x.test_count||0),0),revenue=r.rows.reduce((a,x)=>a+Number(x.net_amount||0),0);res.json({ok:true,from,to,total_tests:total,total_test_revenue:Number(revenue.toFixed(2)),rows:r.rows})}catch(e){console.error('Test count report:',e);res.status(e.httpStatus||500).json({ok:false,error:e.httpStatus?e.message:'Unable to load Total Test Count',detail:e.message})}});
app.get('/api/reports/stock-consumption',requireAuth,requirePermission('report.view'),async(req,res)=>{try{const {from,to,main,center}=reportRange(req);const r=await pool.query(`SELECT TO_CHAR(c.created_at,'DD/MM/YYYY HH24:MI') used_at,s.item_code,s.item_name,s.category,s.unit,c.quantity,c.reference_note,c.created_by FROM stock_consumption c JOIN stock_items s ON s.id=c.item_id WHERE ($1::boolean OR c.center_id=$2::uuid) AND c.created_at >= $3::date AND c.created_at < ($4::date+INTERVAL '1 day') ORDER BY c.created_at DESC,c.id DESC`,[main,center,from,to]);const byItem=await pool.query(`SELECT s.item_code,s.item_name,s.unit,COALESCE(SUM(c.quantity),0)::numeric quantity_used FROM stock_consumption c JOIN stock_items s ON s.id=c.item_id WHERE ($1::boolean OR c.center_id=$2::uuid) AND c.created_at >= $3::date AND c.created_at < ($4::date+INTERVAL '1 day') GROUP BY s.id,s.item_code,s.item_name,s.unit ORDER BY quantity_used DESC,s.item_name`,[main,center,from,to]);res.json({ok:true,from,to,entry_count:r.rowCount,items:byItem.rows,rows:r.rows})}catch(e){console.error('Stock consumption report:',e);res.status(e.httpStatus||500).json({ok:false,error:e.httpStatus?e.message:'Unable to load Stock Consumption',detail:e.message})}});
app.get('/api/reports/account-report',requireAuth,requirePermission('report.view'),async(req,res)=>{try{const {from,to,main,center}=reportRange(req);const args=[main,center,from,to];const inv=await pool.query(`${reportInvoiceCte} SELECT COUNT(*)::int invoice_count,COALESCE(SUM(ri.report_gross),0)::numeric gross_amount,COALESCE(SUM(ri.report_discount),0)::numeric discount_amount,COALESCE(SUM(ri.report_net),0)::numeric net_amount,COALESCE(SUM(ri.report_paid),0)::numeric received_amount,COALESCE(SUM(ri.report_due),0)::numeric due_amount,COUNT(*) FILTER(WHERE ri.legacy_line_fallback)::int legacy_fallback_invoices FROM report_invoices ri JOIN patients p ON p.id=ri.patient_id WHERE ($1::boolean OR p.center_id=$2::uuid) AND ri.created_at >= $3::date AND ri.created_at < ($4::date+INTERVAL '1 day')`,args);const exp=await pool.query(`SELECT COALESCE(SUM(e.amount),0)::numeric expense_amount FROM accounting_expenses e WHERE ($1::boolean OR e.center_id=$2::uuid) AND e.expense_date BETWEEN $3::date AND $4::date`,args);const rows=await pool.query(`SELECT TO_CHAR(e.expense_date,'DD/MM/YYYY') activity_date,e.voucher_no reference,'EXPENSE' activity_type,e.category description,e.amount amount,e.payment_mode FROM accounting_expenses e WHERE ($1::boolean OR e.center_id=$2::uuid) AND e.expense_date BETWEEN $3::date AND $4::date ORDER BY e.expense_date DESC,e.id DESC`,args);const a=inv.rows[0],expense=Number(exp.rows[0].expense_amount||0),received=Number(a.received_amount||0);res.json({ok:true,from,to,summary:{...a,expense_amount:expense,cash_surplus:Number((received-expense).toFixed(2))},rows:rows.rows,note:Number(a.legacy_fallback_invoices||0)>0?'Legacy zero-total invoices are valued from saved test lines. Received/Due remain the amounts actually recorded on invoices.':null})}catch(e){console.error('Account report:',e);res.status(e.httpStatus||500).json({ok:false,error:e.httpStatus?e.message:'Unable to load Account Report',detail:e.message})}});
app.get('/api/reports/supplier-ledger',requireAuth,requirePermission('report.view'),async(req,res)=>{try{const {from,to,main,center}=reportRange(req);const supplier=String(req.query.supplier||'').trim();const r=await pool.query(`SELECT TO_CHAR(p.po_date,'DD/MM/YYYY') po_date,p.po_no,p.supplier,p.item_description,p.quantity,p.rate,p.total_amount,p.status,p.notes FROM purchase_orders p WHERE ($1::boolean OR p.center_id=$2::uuid) AND p.po_date BETWEEN $3::date AND $4::date AND ($5='' OR p.supplier ILIKE $6) ORDER BY p.po_date DESC,p.id DESC`,[main,center,from,to,supplier,`%${supplier}%`]);const suppliers=await pool.query(`SELECT p.supplier,COUNT(*)::int po_count,COALESCE(SUM(p.total_amount),0)::numeric po_value FROM purchase_orders p WHERE ($1::boolean OR p.center_id=$2::uuid) AND p.po_date BETWEEN $3::date AND $4::date GROUP BY p.supplier ORDER BY po_value DESC,p.supplier`,[main,center,from,to]);res.json({ok:true,from,to,supplier,summary:{po_count:r.rowCount,po_value:r.rows.reduce((a,x)=>a+Number(x.total_amount||0),0)},suppliers:suppliers.rows,rows:r.rows,note:'This report reflects recorded purchase orders. Supplier payment transactions are not stored separately in the current database.'})}catch(e){console.error('Supplier ledger report:',e);res.status(e.httpStatus||500).json({ok:false,error:e.httpStatus?e.message:'Unable to load Supplier Ledger',detail:e.message})}});
// ===== END POINT #11 ALL REPORTS PRO =====


// ===== POINT #9 STOCK / INVENTORY — STAGE 1 =====
async function ensurePoint9StockSchema(){
  await pool.query(`CREATE TABLE IF NOT EXISTS stock_items (id BIGSERIAL PRIMARY KEY,center_id UUID,item_code VARCHAR(50) NOT NULL,item_name VARCHAR(180) NOT NULL,category VARCHAR(80) NOT NULL DEFAULT 'General',unit VARCHAR(40) NOT NULL,current_qty NUMERIC(14,2) NOT NULL DEFAULT 0 CHECK(current_qty>=0),minimum_level NUMERIC(14,2) NOT NULL DEFAULT 0 CHECK(minimum_level>=0),batch_no VARCHAR(100),expiry_date DATE,active BOOLEAN NOT NULL DEFAULT TRUE,created_by VARCHAR(120),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS uq_stock_item_code_center ON stock_items (COALESCE(center_id,'00000000-0000-0000-0000-000000000000'::uuid),LOWER(TRIM(item_code)))`);
  await pool.query(`CREATE TABLE IF NOT EXISTS stock_requests (id BIGSERIAL PRIMARY KEY,request_no VARCHAR(30) UNIQUE,center_id UUID,item_id BIGINT NOT NULL REFERENCES stock_items(id),quantity NUMERIC(14,2) NOT NULL CHECK(quantity>0),status VARCHAR(30) NOT NULL DEFAULT 'Pending',notes TEXT,requested_by VARCHAR(120),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS stock_consumption (id BIGSERIAL PRIMARY KEY,center_id UUID,item_id BIGINT NOT NULL REFERENCES stock_items(id),quantity NUMERIC(14,2) NOT NULL CHECK(quantity>0),reference_note VARCHAR(300),created_by VARCHAR(120),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
}
function stockScope(req,alias='s'){const main=req.user.role==='Main Lab Admin';return {main,center:req.user.centerId||null,sql:`($1::boolean OR ${alias}.center_id=$2::uuid)`}}
app.get('/api/stock/items',requireAuth,requirePermission('stock.manage'),async(req,res)=>{try{const sc=stockScope(req,'s');const r=await pool.query(`SELECT s.id,s.item_code,s.item_name,s.category,s.unit,s.current_qty,s.minimum_level,s.batch_no,TO_CHAR(s.expiry_date,'YYYY-MM-DD') expiry_date,s.active,CASE WHEN s.expiry_date<CURRENT_DATE THEN 'EXPIRED' WHEN s.expiry_date<=CURRENT_DATE+30 THEN 'EXPIRING' WHEN s.current_qty<=s.minimum_level THEN 'LOW STOCK' ELSE 'OK' END stock_status FROM stock_items s WHERE ${sc.sql} ORDER BY s.active DESC,s.item_name`,[sc.main,sc.center]);res.json({ok:true,rows:r.rows})}catch(e){console.error('Stock items:',e);res.status(500).json({error:'Unable to load stock items'})}});
app.post('/api/stock/items',requireAuth,requirePermission('stock.manage'),async(req,res)=>{try{const b=req.body||{},code=String(b.item_code||'').trim().toUpperCase(),name=String(b.item_name||'').trim(),cat=String(b.category||'General').trim(),unit=String(b.unit||'').trim(),qty=Number(b.current_qty||0),min=Number(b.minimum_level||0);if(!code||!name||!unit||!Number.isFinite(qty)||qty<0||!Number.isFinite(min)||min<0)return res.status(400).json({error:'Item code, name, unit and valid quantities are required'});const r=await pool.query(`INSERT INTO stock_items(center_id,item_code,item_name,category,unit,current_qty,minimum_level,batch_no,expiry_date,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::date,$10) RETURNING *`,[req.user.centerId||null,code.slice(0,50),name.slice(0,180),cat.slice(0,80),unit.slice(0,40),qty,min,String(b.batch_no||'').trim().slice(0,100)||null,b.expiry_date||null,req.user.username||null]);await writeAudit(pool,req,{action:'CREATE',module:'Stock',entityType:'stock_item',entityId:r.rows[0].id,description:`Stock item created: ${code}`,newData:r.rows[0]});res.status(201).json({ok:true,row:r.rows[0]})}catch(e){console.error('Create stock item:',e);if(e.code==='23505')return res.status(409).json({error:'Item code already exists'});res.status(500).json({error:'Unable to save stock item',detail:e.message})}});
app.get('/api/stock/requests',requireAuth,requirePermission('stock.manage'),async(req,res)=>{try{const sc=stockScope(req,'r');const q=await pool.query(`SELECT r.id,r.request_no,TO_CHAR(r.created_at,'DD/MM/YYYY HH24:MI') request_date,s.item_name,s.item_code,r.quantity,r.status,r.notes,r.requested_by FROM stock_requests r JOIN stock_items s ON s.id=r.item_id WHERE ${sc.sql} ORDER BY r.id DESC LIMIT 250`,[sc.main,sc.center]);res.json({ok:true,rows:q.rows})}catch(e){console.error('Stock requests:',e);res.status(500).json({error:'Unable to load stock requests'})}});
app.post('/api/stock/requests',requireAuth,requirePermission('stock.manage'),async(req,res)=>{try{const item=Number(req.body?.item_id),qty=Number(req.body?.quantity);if(!(item>0)||!(qty>0))return res.status(400).json({error:'Item and valid quantity are required'});const seq=await pool.query(`SELECT nextval(pg_get_serial_sequence('stock_requests','id')) id`),id=seq.rows[0].id,no='SR-'+String(id).padStart(6,'0');const r=await pool.query(`INSERT INTO stock_requests(id,request_no,center_id,item_id,quantity,notes,requested_by) SELECT $1,$2,$3,s.id,$5,$6,$7 FROM stock_items s WHERE s.id=$4 AND ($8::boolean OR s.center_id=$3::uuid) RETURNING *`,[id,no,req.user.centerId||null,item,qty,String(req.body?.notes||'').slice(0,1000)||null,req.user.username||null,req.user.role==='Main Lab Admin']);if(!r.rowCount)return res.status(404).json({error:'Stock item not found'});await writeAudit(pool,req,{action:'CREATE',module:'Stock',entityType:'stock_request',entityId:id,description:`Stock request ${no} created`,newData:r.rows[0]});res.status(201).json({ok:true,row:r.rows[0]})}catch(e){console.error('Create stock request:',e);res.status(500).json({error:'Unable to create stock request',detail:e.message})}});
app.get('/api/stock/alerts',requireAuth,requirePermission('stock.manage'),async(req,res)=>{try{const sc=stockScope(req,'s');const r=await pool.query(`SELECT s.id,s.item_code,s.item_name,s.current_qty,s.minimum_level,s.batch_no,TO_CHAR(s.expiry_date,'YYYY-MM-DD') expiry_date,CASE WHEN s.expiry_date<CURRENT_DATE THEN 'EXPIRED' WHEN s.expiry_date<=CURRENT_DATE+30 THEN 'EXPIRING WITHIN 30 DAYS' WHEN s.current_qty<=s.minimum_level THEN 'LOW STOCK' END alert_type FROM stock_items s WHERE ${sc.sql} AND s.active=TRUE AND (s.current_qty<=s.minimum_level OR s.expiry_date<=CURRENT_DATE+30) ORDER BY CASE WHEN s.expiry_date<CURRENT_DATE THEN 1 WHEN s.current_qty<=s.minimum_level THEN 2 ELSE 3 END,s.item_name`,[sc.main,sc.center]);res.json({ok:true,rows:r.rows})}catch(e){console.error('Stock alerts:',e);res.status(500).json({error:'Unable to load stock alerts'})}});
app.get('/api/stock/consumption',requireAuth,requirePermission('stock.manage'),async(req,res)=>{try{const sc=stockScope(req,'c');const r=await pool.query(`SELECT c.id,TO_CHAR(c.created_at,'DD/MM/YYYY HH24:MI') used_at,s.item_name,s.item_code,c.quantity,c.reference_note,c.created_by FROM stock_consumption c JOIN stock_items s ON s.id=c.item_id WHERE ${sc.sql} ORDER BY c.id DESC LIMIT 250`,[sc.main,sc.center]);res.json({ok:true,rows:r.rows})}catch(e){console.error('Stock consumption:',e);res.status(500).json({error:'Unable to load consumption'})}});
app.post('/api/stock/consumption',requireAuth,requirePermission('stock.manage'),async(req,res)=>{const client=await pool.connect();try{const item=Number(req.body?.item_id),qty=Number(req.body?.quantity);if(!(item>0)||!(qty>0))return res.status(400).json({error:'Item and valid quantity are required'});await client.query('BEGIN');const lock=await client.query(`SELECT * FROM stock_items WHERE id=$1 AND ($2::boolean OR center_id=$3::uuid) FOR UPDATE`,[item,req.user.role==='Main Lab Admin',req.user.centerId||null]);if(!lock.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Stock item not found'})}if(Number(lock.rows[0].current_qty)<qty){await client.query('ROLLBACK');return res.status(400).json({error:'Insufficient stock balance'})}const c=await client.query(`INSERT INTO stock_consumption(center_id,item_id,quantity,reference_note,created_by) VALUES($1,$2,$3,$4,$5) RETURNING *`,[req.user.centerId||null,item,qty,String(req.body?.reference_note||'').slice(0,300)||null,req.user.username||null]);const u=await client.query(`UPDATE stock_items SET current_qty=current_qty-$2,updated_at=NOW() WHERE id=$1 RETURNING *`,[item,qty]);await client.query('COMMIT');await writeAudit(pool,req,{action:'CONSUME',module:'Stock',entityType:'stock_item',entityId:item,description:`Stock consumed: ${qty} ${lock.rows[0].unit} of ${lock.rows[0].item_name}`,oldData:lock.rows[0],newData:u.rows[0]});res.status(201).json({ok:true,row:c.rows[0],item:u.rows[0]})}catch(e){try{await client.query('ROLLBACK')}catch{}console.error('Record consumption:',e);res.status(500).json({error:'Unable to record consumption',detail:e.message})}finally{client.release()}});
// ===== END POINT #9 STOCK / INVENTORY — STAGE 1 =====

// ===== POINT #10 QUALITY CONTROL — STAGE 1 =====
async function ensurePoint10QcSchema(){
  await pool.query(`CREATE TABLE IF NOT EXISTS qc_results (id BIGSERIAL PRIMARY KEY,center_id UUID,qc_date DATE NOT NULL DEFAULT CURRENT_DATE,test_name VARCHAR(180) NOT NULL,analyzer VARCHAR(180) NOT NULL,control_level VARCHAR(40) NOT NULL,lot_no VARCHAR(100),expiry_date DATE,target_mean NUMERIC(18,6) NOT NULL,target_sd NUMERIC(18,6) NOT NULL CHECK(target_sd>0),result_value NUMERIC(18,6) NOT NULL,z_score NUMERIC(18,6) NOT NULL,status VARCHAR(30) NOT NULL,notes TEXT,reviewed BOOLEAN NOT NULL DEFAULT FALSE,review_note TEXT,reviewed_by VARCHAR(120),reviewed_at TIMESTAMPTZ,created_by VARCHAR(120),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_qc_results_scope_date ON qc_results(center_id,qc_date DESC)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_qc_results_status ON qc_results(status,reviewed)`);
}
function qcScope(req,alias='q'){const main=req.user.role==='Main Lab Admin';return {main,center:req.user.centerId||null,sql:`($1::boolean OR ${alias}.center_id=$2::uuid)`}}
function qcDate(v){return /^\d{4}-\d{2}-\d{2}$/.test(String(v||''))?String(v):null}
app.get('/api/qc/results',requireAuth,requirePermission('qc.manage'),async(req,res)=>{try{const sc=qcScope(req,'q'),from=qcDate(req.query.from)||'2000-01-01',to=qcDate(req.query.to)||'2999-12-31',term=String(req.query.q||'').trim();const r=await pool.query(`SELECT q.id,TO_CHAR(q.qc_date,'YYYY-MM-DD') qc_date,q.test_name,q.analyzer,q.control_level,q.lot_no,TO_CHAR(q.expiry_date,'YYYY-MM-DD') expiry_date,q.target_mean,q.target_sd,q.result_value,q.z_score,q.status,q.notes,q.reviewed,q.created_by FROM qc_results q WHERE ${sc.sql} AND q.qc_date BETWEEN $3::date AND $4::date AND ($5='' OR q.test_name ILIKE '%'||$5||'%' OR q.analyzer ILIKE '%'||$5||'%' OR q.control_level ILIKE '%'||$5||'%' OR COALESCE(q.lot_no,'') ILIKE '%'||$5||'%') ORDER BY q.qc_date DESC,q.id DESC LIMIT 500`,[sc.main,sc.center,from,to,term]);res.json({ok:true,rows:r.rows})}catch(e){console.error('QC listing:',e);res.status(500).json({error:'Unable to load QC records'})}});
app.post('/api/qc/results',requireAuth,requirePermission('qc.manage'),async(req,res)=>{try{const b=req.body||{},date=qcDate(b.qc_date)||new Date().toISOString().slice(0,10),test=String(b.test_name||'').trim(),analyzer=String(b.analyzer||'').trim(),level=String(b.control_level||'').trim(),mean=Number(b.target_mean),sd=Number(b.target_sd),value=Number(b.result_value);if(!test||!analyzer||!level||!Number.isFinite(mean)||!Number.isFinite(sd)||sd<=0||!Number.isFinite(value))return res.status(400).json({error:'QC date, test, analyser, control level, valid Mean, SD (>0) and Result are required'});const z=(value-mean)/sd,az=Math.abs(z),status=az>3?'OUT OF RANGE':az>2?'WARNING':'IN RANGE';const r=await pool.query(`INSERT INTO qc_results(center_id,qc_date,test_name,analyzer,control_level,lot_no,expiry_date,target_mean,target_sd,result_value,z_score,status,notes,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *`,[req.user.centerId||null,date,test,analyzer,level,String(b.lot_no||'').trim()||null,qcDate(b.expiry_date),mean,sd,value,z,status,String(b.notes||'').trim()||null,req.user.username||null]);await writeAudit(pool,req,{action:'CREATE',module:'Quality Control',entityType:'qc_result',entityId:r.rows[0].id,description:`QC ${status}: ${test} / ${level}`,newData:r.rows[0]});res.status(201).json({ok:true,row:r.rows[0]})}catch(e){console.error('Save QC:',e);res.status(500).json({error:'Unable to save QC value',detail:e.message})}});
app.get('/api/qc/flags',requireAuth,requirePermission('qc.manage'),async(req,res)=>{try{const sc=qcScope(req,'q');const r=await pool.query(`SELECT q.id,TO_CHAR(q.qc_date,'YYYY-MM-DD') qc_date,q.test_name,q.analyzer,q.control_level,q.lot_no,q.target_mean,q.target_sd,q.result_value,q.z_score,q.status,q.reviewed,q.review_note,q.created_by FROM qc_results q WHERE ${sc.sql} AND q.status<>'IN RANGE' AND q.reviewed=FALSE ORDER BY CASE WHEN q.status='OUT OF RANGE' THEN 1 ELSE 2 END,q.qc_date DESC,q.id DESC LIMIT 250`,[sc.main,sc.center]);res.json({ok:true,rows:r.rows})}catch(e){console.error('QC flags:',e);res.status(500).json({error:'Unable to load QC flags'})}});
app.put('/api/qc/results/:id/review',requireAuth,requirePermission('qc.manage'),async(req,res)=>{try{const id=Number(req.params.id),main=req.user.role==='Main Lab Admin',center=req.user.centerId||null;if(!(id>0))return res.status(400).json({error:'Invalid QC record'});const r=await pool.query(`UPDATE qc_results SET reviewed=TRUE,review_note=$2,reviewed_by=$3,reviewed_at=NOW() WHERE id=$1 AND ($4::boolean OR center_id=$5::uuid) RETURNING *`,[id,String(req.body?.review_note||'Reviewed').slice(0,500),req.user.username||null,main,center]);if(!r.rowCount)return res.status(404).json({error:'QC record not found'});await writeAudit(pool,req,{action:'REVIEW',module:'Quality Control',entityType:'qc_result',entityId:id,description:`QC flag reviewed: ${r.rows[0].test_name}`,newData:r.rows[0]});res.json({ok:true,row:r.rows[0]})}catch(e){console.error('Review QC:',e);res.status(500).json({error:'Unable to review QC flag'})}});
// ===== END POINT #10 QUALITY CONTROL — STAGE 1 =====

// ===== DOCTOR PORTAL STAGE 2 (TEST ONLY): ISOLATED READ-ONLY REPORT ACCESS =====
// Separate from staff users/permissions. Requires Stage 1 schema migration.

const doctorLoginAttempts = new Map();
function doctorThrottle(req,res,next){
  const key=req.ip||'unknown',now=Date.now();
  if(doctorLoginAttempts.size>2000)for(const [k,v] of doctorLoginAttempts)if(now-v.s>900000)doctorLoginAttempts.delete(k);
  let v=doctorLoginAttempts.get(key);if(!v||now-v.s>900000)v={s:now,n:0};
  if(v.n>=15)return res.status(429).json({ok:false,error:'Try again later'});
  v.n++;doctorLoginAttempts.set(key,v);next();
}
const doctorSessionStamp=hash=>sessionStamp(hash);
async function doctorAuth(req,res,next){
  try{
    const h=req.headers.authorization||'';
    if(!h.startsWith('Bearer '))return res.status(401).json({ok:false,error:'Doctor sign-in required'});
    const t=jwt.verify(h.slice(7),process.env.JWT_SECRET);
    if(t.kind!=='doctor'||!t.doctorId||!t.stamp)return res.status(401).json({ok:false,error:'Invalid doctor session'});
    const r=await pool.query(`SELECT a.id,a.doctor_id,a.password_hash FROM doctor_portal_accounts a JOIN doctors d ON d.id=a.doctor_id WHERE a.id=$1 AND a.doctor_id=$2 AND a.active=true AND d.active=true`,[t.accountId,t.doctorId]);
    if(!r.rowCount||doctorSessionStamp(r.rows[0].password_hash)!==t.stamp)return res.status(401).json({ok:false,error:'Doctor session expired'});
    req.doctor={id:r.rows[0].doctor_id,accountId:r.rows[0].id};next();
  }catch(e){if(['JsonWebTokenError','TokenExpiredError','NotBeforeError'].includes(e.name))return res.status(401).json({ok:false,error:'Invalid or expired session'});console.error('Doctor auth:',e);res.status(503).json({ok:false,error:'Authentication unavailable'});}
}
async function doctorLog(req,{doctorId=null,invoiceTestId=null,linkId=null,action,success}){
  try{await pool.query(`INSERT INTO doctor_portal_access_logs(doctor_id,invoice_test_id,report_link_id,action,success,ip_address) VALUES($1,$2,$3,$4,$5,$6)`,[doctorId,invoiceTestId,linkId,action,success,req.ip||null]);}catch(e){console.error('Doctor access audit failed:',e);}
}
// Report is available only when at least one result exists AND every stored result is approved.
const doctorApprovedSql=`EXISTS(SELECT 1 FROM test_results tr WHERE tr.invoice_test_id=it.id) AND NOT EXISTS(SELECT 1 FROM test_results tr WHERE tr.invoice_test_id=it.id AND (tr.status<>'approved' OR tr.approved_at IS NULL))`;
async function doctorReport(invoiceTestId,doctorId=null){
  const r=await pool.query(`SELECT it.id AS invoice_test_id,i.invoice_no,p.mr_number,p.patient_name,p.father_husband,p.phone,p.cnic,p.registration_location,p.age,p.gender,p.ref_by,i.created_at AS registration_date,t.name AS test_name,t.department AS test_department,it.result_remarks,d.name AS doctor_name FROM invoice_tests it JOIN invoices i ON i.id=it.invoice_id JOIN patients p ON p.id=i.patient_id JOIN doctors d ON d.id=p.doctor_id JOIN tests t ON t.id=it.test_id WHERE it.id=$1 AND ($2::bigint IS NULL OR p.doctor_id=$2) AND d.active=true AND ${doctorApprovedSql} LIMIT 1`,[invoiceTestId,doctorId]);
  if(!r.rowCount)return null;
  const values=await pool.query(`SELECT tp.parameter_name,tp.unit,tp.ref_male,tp.ref_female,tp.ref_children,tp.sort_order,tr.result_value,tr.approved_at FROM test_results tr JOIN test_parameters tp ON tp.id=tr.parameter_id WHERE tr.invoice_test_id=$1 AND tr.status='approved' AND tr.approved_at IS NOT NULL ORDER BY tp.sort_order,tp.id`,[invoiceTestId]);
  return {...r.rows[0],results:values.rows};
}
app.post('/api/doctor-portal/login',doctorThrottle,async(req,res)=>{
  const username=String(req.body?.username||'').trim(),password=String(req.body?.password||'');
  if(!username||!password)return res.status(400).json({ok:false,error:'Username and password required'});
  try{
    const r=await pool.query(`SELECT a.id,a.doctor_id,a.password_hash,a.active,d.active AS doctor_active,d.name FROM doctor_portal_accounts a JOIN doctors d ON d.id=a.doctor_id WHERE lower(a.username)=lower($1) LIMIT 1`,[username]);
    const a=r.rows[0];const valid=a?await bcrypt.compare(password,a.password_hash):false;
    if(!valid||!a.active||!a.doctor_active){await doctorLog(req,{doctorId:a?.doctor_id||null,action:'LOGIN_DENIED',success:false});return res.status(401).json({ok:false,error:'Invalid credentials or inactive account'});}
    const token=jwt.sign({kind:'doctor',doctorId:a.doctor_id,accountId:a.id,stamp:doctorSessionStamp(a.password_hash)},process.env.JWT_SECRET,{expiresIn:'4h'});
    await pool.query('UPDATE doctor_portal_accounts SET last_login_at=NOW() WHERE id=$1',[a.id]);
    await doctorLog(req,{doctorId:a.doctor_id,action:'LOGIN',success:true});
    res.json({ok:true,token,doctor:{id:a.doctor_id,name:a.name}});
  }catch(e){console.error('Doctor login:',e);res.status(500).json({ok:false,error:'Login unavailable'});}
});
// Doctor Portal Stage 3: read-only patient/test progress; no billing fields.
// Patient access is enforced by the authenticated doctor ID, not a client parameter.
app.get('/api/doctor-portal/patients',doctorAuth,async(req,res)=>{
  try{
    const r=await pool.query(`
      SELECT p.id AS patient_id,p.mr_number,p.patient_name,p.registration_at,
             it.id AS invoice_test_id,t.name AS test_name,
             CASE
               WHEN EXISTS(SELECT 1 FROM test_results tr WHERE tr.invoice_test_id=it.id)
                AND NOT EXISTS(SELECT 1 FROM test_results tr WHERE tr.invoice_test_id=it.id
                  AND (tr.status<>'approved' OR tr.approved_at IS NULL)) THEN 'Approved'
               WHEN EXISTS(SELECT 1 FROM test_results tr WHERE tr.invoice_test_id=it.id
                  AND tr.status='saved') THEN 'Saved'
               ELSE 'Pending'
             END AS test_status
      FROM patients p
      JOIN doctors d ON d.id=p.doctor_id AND d.active=true
      LEFT JOIN invoices i ON i.patient_id=p.id
      LEFT JOIN invoice_tests it ON it.invoice_id=i.id
      LEFT JOIN tests t ON t.id=it.test_id
      WHERE p.doctor_id=$1
      ORDER BY p.id DESC,it.id ASC
      LIMIT 1000`,[req.doctor.id]);
    const patients=new Map();
    for(const row of r.rows){
      let p=patients.get(row.patient_id);
      if(!p){
        p={patientId:row.patient_id,mrNumber:row.mr_number,
           patientName:row.patient_name,registeredAt:row.registration_at,
           status:'Registered',tests:[]};
        patients.set(row.patient_id,p);
      }
      if(row.invoice_test_id){
        p.tests.push({invoiceTestId:row.invoice_test_id,
          testName:row.test_name,status:row.test_status,
          reportAvailable:row.test_status==='Approved'});
      }
    }
    for(const p of patients.values()){
      if(p.tests.length){
        p.status=p.tests.every(t=>t.status==='Approved')?'Approved':
          p.tests.some(t=>t.status==='Saved')?'Saved':'Pending';
      }
    }
    res.set('Cache-Control','no-store');
    await doctorLog(req,{doctorId:req.doctor.id,action:'LIST_PATIENT_STATUS',success:true});
    res.json({ok:true,patients:[...patients.values()]});
  }catch(e){console.error('Doctor patient status:',e);
    res.status(500).json({ok:false,error:'Unable to load patient status'});}
});
// Doctor Portal: invoice-wise test progress. This endpoint deliberately exposes
// no result values for unapproved tests, and no invoice amounts or prices.
app.get('/api/doctor-portal/invoice-progress',doctorAuth,async(req,res)=>{
  try{
    const r=await pool.query(`
      SELECT i.id AS invoice_id,i.invoice_no,p.mr_number,p.patient_name,
             it.id AS invoice_test_id,t.name AS test_name,
             CASE WHEN ${doctorApprovedSql} THEN 'Approved'
                  WHEN EXISTS(SELECT 1 FROM test_results tr
                              WHERE tr.invoice_test_id=it.id AND tr.status='saved')
                  THEN 'Saved' ELSE 'Pending' END AS test_status,
             CASE WHEN ${doctorApprovedSql}
                  THEN (SELECT MAX(tr.approved_at) FROM test_results tr
                        WHERE tr.invoice_test_id=it.id)
                  ELSE NULL END AS approved_at
      FROM invoices i
      JOIN patients p ON p.id=i.patient_id
      JOIN doctors d ON d.id=p.doctor_id AND d.active=true
      JOIN invoice_tests it ON it.invoice_id=i.id
      JOIN tests t ON t.id=it.test_id
      WHERE p.doctor_id=$1
      ORDER BY i.id DESC,it.id ASC LIMIT 1500`,[req.doctor.id]);
    const invoices=new Map();
    for(const x of r.rows){
      if(!invoices.has(x.invoice_id)) invoices.set(x.invoice_id,{
        invoiceId:x.invoice_id,invoiceNo:x.invoice_no,mrNumber:x.mr_number,
        patientName:x.patient_name,tests:[]});
      invoices.get(x.invoice_id).tests.push({
        invoiceTestId:x.invoice_test_id,testName:x.test_name,
        status:x.test_status,approvedAt:x.approved_at,
        reportAvailable:x.test_status==='Approved'});
    }
    res.set('Cache-Control','no-store');
    await doctorLog(req,{doctorId:req.doctor.id,action:'LIST_INVOICE_PROGRESS',success:true});
    return res.json({ok:true,invoices:[...invoices.values()]});
  }catch(e){console.error('Doctor invoice progress:',e);
    return res.status(500).json({ok:false,error:'Unable to load invoice progress'});}
});
// Doctor Portal combined invoice report: doctor-scoped, approved-only results.
app.get('/api/doctor-portal/invoices/:id/combined',doctorAuth,async(req,res)=>{
 const id=positiveInteger(req.params.id);
 if(!id)return res.status(400).json({ok:false,error:'Invalid invoice'});
 try{
  const rows=await pool.query(`SELECT it.id AS invoice_test_id,t.name AS test_name,
    CASE WHEN ${doctorApprovedSql} THEN 'Approved'
         WHEN EXISTS(SELECT 1 FROM test_results tr WHERE tr.invoice_test_id=it.id AND tr.status='saved') THEN 'Saved'
         ELSE 'Pending' END AS status
    FROM invoices i JOIN patients p ON p.id=i.patient_id
    JOIN doctors d ON d.id=p.doctor_id AND d.active=true
    JOIN invoice_tests it ON it.invoice_id=i.id JOIN tests t ON t.id=it.test_id
    WHERE i.id=$1 AND p.doctor_id=$2 ORDER BY it.id ASC`,[id,req.doctor.id]);
  if(!rows.rowCount)return res.status(404).json({ok:false,error:'Invoice unavailable'});
  const approved=rows.rows.filter(x=>x.status==='Approved');
  const reports=[];
  for(const x of approved){
   const report=await doctorReport(x.invoice_test_id,req.doctor.id);
   if(!report)return res.status(409).json({ok:false,error:'Report approval changed; refresh'});
   reports.push({...report,name:report.test_name});
  }
  let qrPath=null;
  if(reports.length){
   const eligible=await qrEligibleTests(pool,id,approved.map(x=>x.invoice_test_id));
   if(eligible.rowCount!==approved.length)return res.status(409).json({ok:false,error:'Report approval changed; refresh'});
   const {randomBytes,createHash}=await import('node:crypto');
   const secret=randomBytes(32).toString('hex');
   const hash=createHash('sha256').update(secret).digest('hex');
   await pool.query(`INSERT INTO report_qr_links
     (invoice_id,token_hash,selected_invoice_test_ids,created_by,expires_at)
     VALUES($1,$2,$3::jsonb,NULL,NULL)`,
     [id,hash,JSON.stringify(approved.map(x=>x.invoice_test_id))]);
   qrPath='/r/#'+secret;
  }
  res.set({'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});
  await doctorLog(req,{doctorId:req.doctor.id,action:'VIEW_COMBINED_INVOICE',success:true});
  res.json({ok:true,reports,pending:rows.rows.filter(x=>x.status!=='Approved').map(x=>({testName:x.test_name,status:x.status})),qrPath});
 }catch(e){console.error('Doctor combined invoice:',e);res.status(500).json({ok:false,error:'Unable to load combined report'});}
});
app.get('/api/doctor-portal/reports',doctorAuth,async(req,res)=>{
  try{
    const r=await pool.query(`SELECT it.id AS invoice_test_id,i.invoice_no,p.mr_number,p.patient_name,t.name AS test_name,i.created_at AS registration_date, (SELECT MAX(tr.approved_at) FROM test_results tr WHERE tr.invoice_test_id=it.id) AS approved_at FROM invoice_tests it JOIN invoices i ON i.id=it.invoice_id JOIN patients p ON p.id=i.patient_id JOIN tests t ON t.id=it.test_id WHERE p.doctor_id=$1 AND ${doctorApprovedSql} ORDER BY it.id DESC LIMIT 250`,[req.doctor.id]);
    await doctorLog(req,{doctorId:req.doctor.id,action:'LIST_REPORTS',success:true});res.json({ok:true,reports:r.rows});
  }catch(e){console.error('Doctor reports:',e);res.status(500).json({ok:false,error:'Unable to load reports'});}
});
// Doctor Portal QR: doctor-scoped approved test, existing patient QR verification system.
app.post('/api/doctor-portal/reports/:id/qr-link',doctorAuth,async(req,res)=>{
  const id=positiveInteger(req.params.id);
  if(!id)return res.status(400).json({ok:false,error:'Invalid report'});
  try{
    // Doctor ownership and full approval are verified on the server.
    const report=await doctorReport(id,req.doctor.id);
    if(!report){
      await doctorLog(req,{doctorId:req.doctor.id,invoiceTestId:id,action:'CREATE_REPORT_QR',success:false});
      return res.status(404).json({ok:false,error:'Approved report unavailable'});
    }
    const inv=await pool.query(`SELECT i.id FROM invoices i JOIN invoice_tests it ON it.invoice_id=i.id
      JOIN patients p ON p.id=i.patient_id WHERE it.id=$1 AND p.doctor_id=$2 AND i.invoice_no=$3 LIMIT 1`,
      [id,req.doctor.id,report.invoice_no]);
    if(!inv.rowCount)return res.status(404).json({ok:false,error:'Approved report unavailable'});
    const eligible=await qrEligibleTests(pool,inv.rows[0].id,[id]);
    if(eligible.rowCount!==1)return res.status(409).json({ok:false,error:'Report approval changed; reload report'});
    const {randomBytes,createHash}=await import('node:crypto');
    const secret=randomBytes(32).toString('hex');
    const hash=createHash('sha256').update(secret).digest('hex');
    const saved=await pool.query(`INSERT INTO report_qr_links
      (invoice_id,token_hash,selected_invoice_test_ids,created_by,expires_at)
      VALUES($1,$2,$3::jsonb,NULL,NULL) RETURNING id,expires_at`,
      [inv.rows[0].id,hash,JSON.stringify([id])]);
    await doctorLog(req,{doctorId:req.doctor.id,invoiceTestId:id,action:'CREATE_REPORT_QR',success:true});
    res.set({'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});
    return res.status(201).json({ok:true,path:'/r/#'+secret,expiresAt:saved.rows[0].expires_at});
  }catch(e){console.error('Doctor QR creation:',e);return res.status(500).json({ok:false,error:'Unable to create secure report QR'});}
});
app.get('/api/doctor-portal/reports/:id',doctorAuth,async(req,res)=>{
  const id=positiveInteger(req.params.id);if(!id)return res.status(400).json({ok:false,error:'Invalid report'});
  try{const report=await doctorReport(id,req.doctor.id);await doctorLog(req,{doctorId:req.doctor.id,invoiceTestId:id,action:'VIEW_REPORT',success:!!report});if(!report)return res.status(404).json({ok:false,error:'Approved report not found'});res.json({ok:true,report});}
  catch(e){console.error('Doctor report:',e);res.status(500).json({ok:false,error:'Unable to load report'});}
});
// DOCTOR MASTER SYNC QA: central PostgreSQL is the only authoritative source.
// Preserve doctor IDs and portal accounts. Never silently merge, delete or reassign.
function doctorMasterNormalize(name){return String(name||'').toUpperCase().replace(/[^A-Z0-9]/g,'');}
async function doctorMasterNameExists(db,name,exceptId=null){
  const n=doctorMasterNormalize(name);
  const q=await db.query(`SELECT id FROM doctors WHERE UPPER(REGEXP_REPLACE(name,'[^A-Za-z0-9]','','g'))=$1 AND ($2::bigint IS NULL OR id<>$2) LIMIT 1`,[n,exceptId]);
  return q.rowCount>0;
}
function doctorMasterPayload(body){
  const b=body||{};
  return {name:String(b.name||'').trim(),clinic:String(b.clinic||'').trim(),phone:String(b.phone||'').trim(),address:String(b.address||'').trim(),speciality:String(b.speciality||'').trim(),active:b.active!==false};
}
function doctorMasterValid(d){return !!d.name&&d.name.length<=160&&d.clinic.length<=180&&d.phone.length<=30&&d.address.length<=300&&d.speciality.length<=160;}
app.get('/api/admin/doctor-master',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  try{const q=await pool.query(`SELECT id,name,doctor_code,clinic_name AS clinic,phone,clinic_address AS address,speciality,active FROM doctors ORDER BY name,id LIMIT 1000`);
    res.set('Cache-Control','no-store');return res.json({ok:true,doctors:q.rows});
  }catch(e){console.error('Doctor master list:',e);return res.status(500).json({ok:false,error:'Unable to load doctor master'});}
});
app.post('/api/admin/doctor-master',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  const d=doctorMasterPayload(req.body);if(!doctorMasterValid(d))return res.status(400).json({ok:false,error:'Invalid doctor fields'});
  const client=await pool.connect();try{
    await client.query('BEGIN');
    // Serialize creation to prevent two concurrent duplicate registrations.
    await client.query(`SELECT pg_advisory_xact_lock(20261101,1)`);
    if(await doctorMasterNameExists(client,d.name)){await client.query('ROLLBACK');return res.status(409).json({ok:false,error:'Doctor name already exists (including punctuation variants)'});}
    const code='DRM-'+(await client.query(`SELECT nextval(pg_get_serial_sequence('doctors','id')) AS id`)).rows[0].id;
    const r=await client.query(`INSERT INTO doctors(name,doctor_code,phone,clinic_name,clinic_address,speciality,active) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,name,doctor_code,clinic_name AS clinic,phone,clinic_address AS address,speciality,active`,[d.name,code,d.phone||null,d.clinic||null,d.address||null,d.speciality||null,d.active]);
    await client.query('COMMIT');await writeAudit(pool,req,{action:'CREATE',module:'Doctor Management',entityType:'doctor',entityId:r.rows[0].id,newData:r.rows[0]});return res.status(201).json({ok:true,doctor:r.rows[0]});
  }catch(e){try{await client.query('ROLLBACK')}catch{}console.error('Doctor master create:',e);return res.status(e.code==='23505'?409:500).json({ok:false,error:e.code==='23505'?'Doctor code already exists':'Unable to save doctor'});}finally{client.release()}
});
app.patch('/api/admin/doctor-master/:id',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  const id=positiveInteger(req.params.id),d=doctorMasterPayload(req.body);
  if(!id||!doctorMasterValid(d))return res.status(400).json({ok:false,error:'Invalid doctor fields'});
  const client=await pool.connect();try{
    await client.query('BEGIN');await client.query(`SELECT pg_advisory_xact_lock(20261101,1)`);
    const old=await client.query('SELECT id,name,active FROM doctors WHERE id=$1 FOR UPDATE',[id]);
    if(!old.rowCount){await client.query('ROLLBACK');return res.status(404).json({ok:false,error:'Doctor not found'});}
    if(await doctorMasterNameExists(client,d.name,id)){await client.query('ROLLBACK');return res.status(409).json({ok:false,error:'Doctor name already exists (including punctuation variants)'});}
    // Do not silently deactivate a doctor with an active portal account.
    if(!d.active){const account=await client.query('SELECT id FROM doctor_portal_accounts WHERE doctor_id=$1 AND active=true LIMIT 1',[id]);
      if(account.rowCount){await client.query('ROLLBACK');return res.status(409).json({ok:false,error:'Doctor has an active Portal account; disable that account separately before disabling the doctor'});}}
    const r=await client.query(`UPDATE doctors SET name=$2,phone=$3,clinic_name=$4,clinic_address=$5,speciality=$6,active=$7 WHERE id=$1 RETURNING id,name,doctor_code,clinic_name AS clinic,phone,clinic_address AS address,speciality,active`,[id,d.name,d.phone||null,d.clinic||null,d.address||null,d.speciality||null,d.active]);
    await client.query('COMMIT');await writeAudit(pool,req,{action:'UPDATE',module:'Doctor Management',entityType:'doctor',entityId:id,oldData:old.rows[0],newData:r.rows[0]});return res.json({ok:true,doctor:r.rows[0]});
  }catch(e){try{await client.query('ROLLBACK')}catch{}console.error('Doctor master update:',e);return res.status(500).json({ok:false,error:'Unable to update doctor'});}finally{client.release()}
});
// DOCTOR MANAGEMENT | TEST ONLY | Main Lab Admin access.
app.get('/api/admin/doctors',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  try{
    const r=await pool.query(`SELECT d.id,d.name,d.doctor_code,d.phone,d.clinic_name,d.clinic_address,d.active,d.created_at,a.id AS account_id,a.username,a.active AS account_active
      FROM doctors d LEFT JOIN doctor_portal_accounts a ON a.doctor_id=d.id ORDER BY d.id DESC LIMIT 500`);
    res.json({ok:true,doctors:r.rows});
  }catch(e){console.error('Doctor list error:',e);res.status(500).json({ok:false,error:'Unable to load doctors'});}
});
app.post('/api/admin/doctors',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  const b=req.body||{};
  const name=String(b.name||'').trim(),code=String(b.doctorCode||'').trim().toUpperCase(),phone=String(b.phone||'').trim();
  const clinic=String(b.clinicName||'').trim(),address=String(b.clinicAddress||'').trim();
  if(!name||name.length>160||!/^[-A-Z0-9]{2,30}$/.test(code)||phone.length>30||clinic.length>180||address.length>300)
    return res.status(400).json({ok:false,error:'Valid doctor name and unique code (2-30 letters/numbers/hyphens) required'});
  try{
    const r=await pool.query(`INSERT INTO doctors(name,doctor_code,phone,clinic_name,clinic_address) VALUES($1,$2,$3,$4,$5)
      RETURNING id,name,doctor_code,phone,clinic_name,clinic_address,active`,[name,code,phone||null,clinic||null,address||null]);
    await writeAudit(pool,req,{action:'CREATE',module:'Doctor Management',entityType:'doctor',entityId:r.rows[0].id,description:'Doctor registered',newData:r.rows[0]});
    res.status(201).json({ok:true,doctor:r.rows[0]});
  }catch(e){console.error('Create doctor error:',e);res.status(e.code==='23505'?409:500).json({ok:false,error:e.code==='23505'?'Doctor code already exists':'Unable to create doctor'});}
});
// Admin provisions doctor credentials; never expose password hashes.
app.post('/api/doctor-portal/accounts',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  const doctorId=positiveInteger(req.body?.doctorId),username=String(req.body?.username||'').trim(),password=String(req.body?.password||'');
  if(!doctorId||!/^.{3,100}$/.test(username)||password.length<12)return res.status(400).json({ok:false,error:'Valid doctorId, username (3-100), password (12+) required'});
  try{const d=await pool.query('SELECT 1 FROM doctors WHERE id=$1 AND active=true',[doctorId]);if(!d.rowCount)return res.status(404).json({ok:false,error:'Active doctor not found'});
    const hash=await bcrypt.hash(password,12);
    const r=await pool.query('INSERT INTO doctor_portal_accounts(doctor_id,username,password_hash,active) VALUES($1,$2,$3,false) RETURNING id,doctor_id,username,active',[doctorId,username,hash]);
    await writeAudit(pool,req,{action:'CREATE',module:'Doctor Portal',entityType:'doctor_account',entityId:r.rows[0].id,description:'Doctor account created inactive'});
    res.status(201).json({ok:true,account:r.rows[0]});
  }catch(e){
    // TEST diagnostics: never log plaintext credentials, hashes or JWTs.
    console.error('[Doctor Portal] Create account failed:', {
      code: e.code || null,
      message: e.message || 'Unknown database error',
      table: e.table || null,
      constraint: e.constraint || null
    });
    res.status(e.code==='23505'?409:500).json({
      ok:false,
      error:e.code==='23505'?'Doctor account or username already exists':'Unable to create doctor account'
    });
  }
});
app.patch('/api/doctor-portal/accounts/:id/active',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  const id=positiveInteger(req.params.id);if(!id||typeof req.body?.active!=='boolean')return res.status(400).json({ok:false,error:'Valid account ID and active boolean required'});
  try{const r=await pool.query('UPDATE doctor_portal_accounts SET active=$2,updated_at=NOW() WHERE id=$1 RETURNING id,doctor_id,username,active',[id,req.body.active]);if(!r.rowCount)return res.status(404).json({ok:false,error:'Account not found'});
    await writeAudit(pool,req,{action:'UPDATE',module:'Doctor Portal',entityType:'doctor_account',entityId:id,description:`Doctor account active=${req.body.active}`});res.json({ok:true,account:r.rows[0]});
  }catch(e){res.status(500).json({ok:false,error:'Unable to update doctor account'});}
});

// Doctor Portal: admin-only password reset. Existing JWTs are revoked because doctorAuth checks password hash.
app.patch('/api/doctor-portal/accounts/:id/password',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  const id=positiveInteger(req.params.id),password=String(req.body?.password||'');
  if(!id||password.length<12||password.length>256)return res.status(400).json({ok:false,error:'Valid account and password (12-256 characters) required'});
  try{
    const hash=await bcrypt.hash(password,12);
    const r=await pool.query('UPDATE doctor_portal_accounts SET password_hash=$2,updated_at=NOW() WHERE id=$1 RETURNING id,doctor_id,username',[id,hash]);
    if(!r.rowCount)return res.status(404).json({ok:false,error:'Doctor portal account not found'});
    await writeAudit(pool,req,{action:'PASSWORD_RESET',module:'Doctor Portal',entityType:'doctor_account',entityId:id,description:'Doctor portal password reset by admin'});
    return res.json({ok:true});
  }catch(e){console.error('Doctor portal password reset failed:',e.code||e.message);return res.status(500).json({ok:false,error:'Unable to reset doctor password'});}
});

// Explicit doctor assignment; free-text ref_by remains unchanged.
app.patch('/api/doctor-portal/patients/:id/doctor',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  const id=positiveInteger(req.params.id),doctorId=req.body?.doctorId===null?null:positiveInteger(req.body?.doctorId);
  if(!id||(req.body?.doctorId!==null&&!doctorId))return res.status(400).json({ok:false,error:'Valid patient ID and doctorId required'});
  try{if(doctorId){const d=await pool.query('SELECT 1 FROM doctors WHERE id=$1 AND active=true',[doctorId]);if(!d.rowCount)return res.status(404).json({ok:false,error:'Doctor not found'});}
    const r=await pool.query('UPDATE patients SET doctor_id=$2 WHERE id=$1 RETURNING id,mr_number,doctor_id',[id,doctorId]);if(!r.rowCount)return res.status(404).json({ok:false,error:'Patient not found'});
    await writeAudit(pool,req,{action:'UPDATE',module:'Doctor Portal',entityType:'patient',entityId:id,description:'Patient doctor assignment changed',newData:{doctor_id:doctorId}});res.json({ok:true,patient:r.rows[0]});
  }catch(e){res.status(500).json({ok:false,error:'Unable to assign doctor'});}
});
// Secure links: 32-byte random bearer secret; only SHA-256 hash is stored.
app.post('/api/doctor-portal/report-links',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  const id=positiveInteger(req.body?.invoiceTestId),hours=Number(req.body?.expiresInHours??24);
  if(!id||!Number.isInteger(hours)||hours<1||hours>168)return res.status(400).json({ok:false,error:'Valid invoiceTestId and expiry (1-168 hours) required'});
  try{const report=await doctorReport(id);if(!report)return res.status(404).json({ok:false,error:'Approved doctor-linked report not found'});
    const {randomBytes,createHash}=await import('node:crypto');const token=randomBytes(32).toString('hex'),hash=createHash('sha256').update(token).digest('hex');
    const r=await pool.query(`INSERT INTO doctor_report_links(invoice_test_id,token_hash,expires_at,created_by) VALUES($1,$2,NOW()+($3::int*INTERVAL '1 hour'),$4) RETURNING id,invoice_test_id,expires_at`,[id,hash,hours,req.user.userId]);
    await writeAudit(pool,req,{action:'CREATE',module:'Doctor Portal',entityType:'report_link',entityId:r.rows[0].id,description:'Secure report link created'});
    res.status(201).json({ok:true,link:r.rows[0],token,note:'Token is shown once. Treat as confidential.'});
  }catch(e){console.error('Create report link:',e);res.status(500).json({ok:false,error:'Unable to create report link'});}
});
app.patch('/api/doctor-portal/report-links/:id/revoke',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  const id=positiveInteger(req.params.id);if(!id)return res.status(400).json({ok:false,error:'Invalid link ID'});
  try{const r=await pool.query('UPDATE doctor_report_links SET revoked_at=COALESCE(revoked_at,NOW()) WHERE id=$1 RETURNING id,revoked_at',[id]);if(!r.rowCount)return res.status(404).json({ok:false,error:'Link not found'});
    await writeAudit(pool,req,{action:'REVOKE',module:'Doctor Portal',entityType:'report_link',entityId:id,description:'Secure report link revoked'});res.json({ok:true,link:r.rows[0]});
  }catch(e){res.status(500).json({ok:false,error:'Unable to revoke link'});}
});
app.get('/api/doctor-report-link/:token',async(req,res)=>{
  const token=String(req.params.token||'');if(!/^[a-f0-9]{64}$/.test(token))return res.status(404).json({ok:false,error:'Link unavailable'});
  try{const {createHash}=await import('node:crypto');const hash=createHash('sha256').update(token).digest('hex');
    const r=await pool.query('SELECT id,invoice_test_id FROM doctor_report_links WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at>NOW() LIMIT 1',[hash]);
    if(!r.rowCount)return res.status(404).json({ok:false,error:'Link unavailable'});
    const link=r.rows[0],report=await doctorReport(link.invoice_test_id);
    await doctorLog(req,{invoiceTestId:link.invoice_test_id,linkId:link.id,action:'LINK_VIEW',success:!!report});
    if(!report)return res.status(404).json({ok:false,error:'Report unavailable'});
    await pool.query('UPDATE doctor_report_links SET access_count=access_count+1,last_accessed_at=NOW() WHERE id=$1',[link.id]);
    res.set('Cache-Control','no-store');res.set('Referrer-Policy','no-referrer');res.json({ok:true,report});
  }catch(e){console.error('Report link:',e);res.status(500).json({ok:false,error:'Unable to load report'});}
});
// ===== STEP 36: PATIENT QR REPORT LINKS (separate from Doctor Portal) =====
// Bearer links: anyone possessing the QR can view the selected approved results.
// Keep the token private. Store only its SHA-256 hash. No invoice number as auth.
const qrReportAttempts=new Map();
function qrReportThrottle(req,res,next){
  const now=Date.now(),key=req.ip||req.socket?.remoteAddress||'unknown';
  if(qrReportAttempts.size>2000){for(const [k,v] of qrReportAttempts)if(now-v.start>60000)qrReportAttempts.delete(k);}
  let v=qrReportAttempts.get(key);
  if(!v||now-v.start>60000){v={start:now,count:0};qrReportAttempts.set(key,v);}
  if(++v.count>60)return res.status(429).json({ok:false,error:'Please try again later'});
  next();
}
const qrApprovedSql=`EXISTS(SELECT 1 FROM test_results tr WHERE tr.invoice_test_id=it.id)
  AND NOT EXISTS(SELECT 1 FROM test_results tr WHERE tr.invoice_test_id=it.id
    AND (tr.status<>'approved' OR tr.approved_at IS NULL))`;
async function qrEligibleTests(db,invoiceId,ids){
  return db.query(`SELECT it.id,t.name,t.department FROM invoice_tests it
    JOIN tests t ON t.id=it.test_id
    WHERE it.invoice_id=$1 AND it.id=ANY($2::bigint[]) AND ${qrApprovedSql}
    ORDER BY it.id`,[invoiceId,ids]);
}
// Website report lookup QA: existing report viewer, no new renderer.
// Invoice + registered phone verification. No raw token stored in database.
app.use('/api/public/report-lookup',express.urlencoded({extended:false,limit:'4kb'}));
const websiteLookupAttempts=new Map();
function websiteLookupThrottle(req,res,next){
  const now=Date.now(),key=req.ip||req.socket?.remoteAddress||'unknown';
  if(websiteLookupAttempts.size>2000){for(const [k,v] of websiteLookupAttempts)if(now-v.start>900000)websiteLookupAttempts.delete(k);}
  let v=websiteLookupAttempts.get(key);
  if(!v||now-v.start>900000){v={start:now,count:0};websiteLookupAttempts.set(key,v);}
  if(++v.count>8){res.set('Retry-After','900');return res.status(429).send('Too many attempts. Please try again later.');}
  next();
}
function normalizePkMobile(v){
  const digits=String(v||'').replace(/\D/g,'');
  const local=digits.startsWith('0092')?'0'+digits.slice(4):digits.startsWith('92')?'0'+digits.slice(2):digits;
  return /^03\d{9}$/.test(local)?local:null;
}
app.post('/api/public/report-lookup',websiteLookupThrottle,async(req,res)=>{
  res.set({'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});
  const unavailable=()=>res.redirect(303,'https://rayyanlab.com/?report=unavailable#online-reports');
  const invoiceNo=String(req.body?.invoiceNo||'').trim();
  const phone=normalizePkMobile(req.body?.phone);
  if(!/^INV-[A-Za-z0-9-]{1,50}$/.test(invoiceNo)||!phone)return unavailable();
  try{
    const found=await pool.query(`SELECT i.id,p.phone FROM invoices i JOIN patients p ON p.id=i.patient_id
      WHERE i.invoice_no=$1 LIMIT 1`,[invoiceNo]);
    if(found.rowCount!==1||normalizePkMobile(found.rows[0].phone)!==phone)return unavailable();
    const invoiceId=found.rows[0].id;
    // Do not allow public lookup to bypass an administrator-revoked report link.
    const revoked=await pool.query('SELECT 1 FROM report_qr_links WHERE invoice_id=$1 AND revoked_at IS NOT NULL LIMIT 1',[invoiceId]);
    if(revoked.rowCount)return unavailable();
    // Do not publish a partial invoice: every invoice test must be fully approved.
    const eligible=await pool.query(`SELECT it.id, (${qrApprovedSql}) AS approved
      FROM invoice_tests it WHERE it.invoice_id=$1 ORDER BY it.id LIMIT 101`,[invoiceId]);
    if(!eligible.rowCount||eligible.rowCount>100||eligible.rows.some(row=>!row.approved))return unavailable();
    const ids=eligible.rows.map(row=>row.id);
    const {randomBytes,createHash}=await import('node:crypto');
    const token=randomBytes(32).toString('hex');
    const hash=createHash('sha256').update(token).digest('hex');
    await pool.query(`INSERT INTO report_qr_links
      (invoice_id,token_hash,selected_invoice_test_ids,created_by,expires_at)
      VALUES($1,$2,$3::jsonb,NULL,NULL)`,[invoiceId,hash,JSON.stringify(ids)]);
    return res.redirect(303,'/r/#'+token);
  }catch(e){console.error('Website report lookup error:',e);return unavailable();}
});
app.post('/api/report-qr-links',requireAuth,requirePermission('report.view'),async(req,res)=>{
  const invoiceNo=String(req.body?.invoiceNo||'').trim();
  const ids=req.body?.invoiceTestIds;
  // Patient report QR links are permanent by policy; expiryHours is ignored for legacy clients.
  if(!invoiceNo||invoiceNo.length>100||!Array.isArray(ids)||ids.length<1||ids.length>100)
    return res.status(400).json({ok:false,error:'Invoice and selected test IDs required'});
  const clean=ids.map(positiveInteger);
  if(clean.some(x=>!x)||new Set(clean).size!==clean.length)
    return res.status(400).json({ok:false,error:'Invalid or duplicate test IDs'});
  try{
    const invoice=await pool.query(`SELECT i.id,p.center_id FROM invoices i
      JOIN patients p ON p.id=i.patient_id WHERE i.invoice_no=$1 LIMIT 1`,[invoiceNo]);
    if(!invoice.rowCount)return res.status(404).json({ok:false,error:'Invoice unavailable'});
    const inv=invoice.rows[0];
    if(req.user.role!=='Main Lab Admin'&&String(req.user.centerId||'')!==String(inv.center_id||''))
      return res.status(403).json({ok:false,error:'Access denied'});
    const eligible=await qrEligibleTests(pool,inv.id,clean);
    if(eligible.rowCount!==clean.length)
      return res.status(409).json({ok:false,error:'Every selected test must have approved results'});
    const {randomBytes,createHash}=await import('node:crypto');
    const token=randomBytes(32).toString('hex');
    const hash=createHash('sha256').update(token).digest('hex');
    const saved=await pool.query(`INSERT INTO report_qr_links
      (invoice_id,token_hash,selected_invoice_test_ids,created_by,expires_at)
      VALUES($1,$2,$3::jsonb,$4,NULL) RETURNING id,created_at,expires_at`,
      [inv.id,hash,JSON.stringify(clean),req.user.userId]);
    await writeAudit(pool,req,{action:'CREATE',module:'Report QR',entityType:'report_qr_link',
      entityId:saved.rows[0].id,description:'Patient report QR link created'});
    res.set('Cache-Control','no-store');
    res.status(201).json({ok:true,id:saved.rows[0].id,token,
      path:'/r/#'+token,createdAt:saved.rows[0].created_at,expiresAt:saved.rows[0].expires_at,
      warning:'Anyone with this link can view selected approved report results. Keep it private.'});
  }catch(e){console.error('Create patient QR:',e);res.status(500).json({ok:false,error:'Unable to create report QR'});}
});
app.patch('/api/report-qr-links/:id/revoke',requireAuth,allowRoles('Main Lab Admin'),async(req,res)=>{
  const id=positiveInteger(req.params.id);
  if(!id)return res.status(400).json({ok:false,error:'Invalid link ID'});
  try{
    const r=await pool.query(`UPDATE report_qr_links SET revoked_at=COALESCE(revoked_at,NOW())
      WHERE id=$1 RETURNING id,revoked_at`,[id]);
    if(!r.rowCount)return res.status(404).json({ok:false,error:'Link unavailable'});
    await writeAudit(pool,req,{action:'REVOKE',module:'Report QR',entityType:'report_qr_link',entityId:id,
      description:'Patient report QR revoked'});
    res.json({ok:true,link:r.rows[0]});
  }catch(e){console.error('Revoke patient QR:',e);res.status(500).json({ok:false,error:'Unable to revoke QR'});}
});
app.get('/api/report-qr/:token',qrReportThrottle,async(req,res)=>{
  res.set('Cache-Control','no-store');res.set('Referrer-Policy','no-referrer');
  const token=String(req.params.token||'');
  if(!/^[a-f0-9]{64}$/.test(token))return res.status(404).json({ok:false,error:'Report unavailable'});
  try{
    const {createHash}=await import('node:crypto');
    const hash=createHash('sha256').update(token).digest('hex');
    const linkResult=await pool.query(`SELECT id,invoice_id,selected_invoice_test_ids
      FROM report_qr_links WHERE token_hash=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>NOW()) LIMIT 1`,[hash]);
    if(!linkResult.rowCount)return res.status(404).json({ok:false,error:'Report unavailable'});
    const link=linkResult.rows[0];
    const ids=link.selected_invoice_test_ids;
    if(!Array.isArray(ids)||!ids.length||ids.length>100||ids.some(x=>!positiveInteger(x))||new Set(ids.map(String)).size!==ids.length)
      return res.status(404).json({ok:false,error:'Report unavailable'});
    const eligible=await qrEligibleTests(pool,link.invoice_id,ids);
    // Re-check live approval on every view; never leak saved/pending values.
    if(eligible.rowCount!==ids.length)return res.status(404).json({ok:false,error:'Report unavailable'});
    const header=await pool.query(`SELECT i.invoice_no,i.created_at AS registration_date,
      p.patient_name,p.title,p.father_husband,p.age,p.gender,p.mr_number,p.phone,p.cnic,p.ref_by,p.registration_location
      FROM invoices i JOIN patients p ON p.id=i.patient_id WHERE i.id=$1`,[link.invoice_id]);
    if(!header.rowCount)return res.status(404).json({ok:false,error:'Report unavailable'});
    const rows=await pool.query(`SELECT tr.invoice_test_id,tp.parameter_name,tp.unit,
      tp.ref_male,tp.ref_female,tp.ref_children,COALESCE(tp.interpretation,'') AS interpretation,tr.result_value,tr.approved_at
      FROM test_results tr JOIN test_parameters tp ON tp.id=tr.parameter_id
      WHERE tr.invoice_test_id=ANY($1::bigint[]) AND tr.status='approved' AND tr.approved_at IS NOT NULL
      ORDER BY tr.invoice_test_id,tp.sort_order,tp.id`,[ids]);
    const reports=eligible.rows.map(t=>({...t,results:rows.rows.filter(r=>String(r.invoice_test_id)===String(t.id))}));
    await pool.query(`UPDATE report_qr_links SET access_count=access_count+1,last_accessed_at=NOW()
      WHERE id=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>NOW())`,[link.id]);
    res.json({ok:true,patient:header.rows[0],tests:reports});
  }catch(e){console.error('Patient QR view:',e);res.status(500).json({ok:false,error:'Unable to load report'});}
});
// New QR links use /r/#token so the initial HTML request contains no token.
// Existing legacy /r/:token links redirect for backward compatibility; their first request still contains the token.
app.get('/r/:token',(req,res)=>{
  res.set({'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});
  if(!/^[a-f0-9]{64}$/.test(req.params.token))return res.status(404).send('Report unavailable');
  return res.redirect(302,'/r/#'+req.params.token);
});
// QR uses the ORIGINAL Main Lab report functions and CSS (isolated integration QA).
// Static asset names are fixed; no user-controlled filesystem path is accepted.
const qrQaAssetMap = Object.freeze({
  '/rayyan-qr-original-viewer.js': ['rayyan-qr-original-viewer.js', 'application/javascript; charset=utf-8'],
  '/rayyan-original-report.js': ['rayyan-original-report.js', 'application/javascript; charset=utf-8'],
  '/rayyan-original-report.css': ['rayyan-original-report.css', 'text/css; charset=utf-8'],
  '/rayyan-qr-encoder.js': ['rayyan-qr-encoder.js', 'application/javascript; charset=utf-8']
});
for (const [route, [filename, contentType]] of Object.entries(qrQaAssetMap)) {
  app.get(route, (_req, res) => {
    res.set('Content-Type', contentType);
    res.set('Cache-Control', 'no-store');
    res.set('X-Content-Type-Options', 'nosniff');
    return res.sendFile(path.join(__dirname, filename));
  });
}
app.get('/r/', (_req, res) => {
  res.set('Cache-Control', 'no-store');
  res.set('Referrer-Policy', 'no-referrer');
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
  return res.sendFile(path.join(__dirname, 'RAYYAN_LAB_QR_ORIGINAL_VIEWER_QA.html'));
});

// ===== END STEP 36 BACKEND =====

// ===== END DOCTOR PORTAL STAGE 2 =====


// Render repository uses a flat root; local development may use ../frontend.
const fs = await import('node:fs');
const frontendDir = [__dirname, path.join(__dirname, '../frontend')]
  .find(dir => fs.existsSync(path.join(dir, 'index.html')));
if (frontendDir) {
  app.use(express.static(frontendDir));
  app.get('*', (_req, res) => res.sendFile(path.join(frontendDir, 'index.html')));
} else {
  console.warn('Frontend index.html not found beside server.js or in ../frontend');
}

Promise.all([ensurePoint8AccountingSchema(),ensurePoint9StockSchema(),ensurePoint10QcSchema()]).then(()=>app.listen(process.env.PORT||3000,()=>console.log(`RAYYAN LAB LIMS API listening on ${process.env.PORT||3000}`))).catch(e=>{console.error('Database schema init failed:',e);process.exit(1)});








