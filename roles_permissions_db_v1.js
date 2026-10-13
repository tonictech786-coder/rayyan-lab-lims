/* RAYYAN LAB LIMS
   Point #5 — Roles & Permissions DB Adapter V1
   PostgreSQL-backed role matrix
*/
(() => {
  "use strict";

  const ROLE_API = "/api/role-permissions";

  async function getRolesFromDB() {
    const data = await apiRequest(ROLE_API);

    if (!data || data.ok !== true || !Array.isArray(data.roles)) {
      throw new Error("Unable to load roles & permissions.");
    }

    return data.roles.map(r => ({
      id: r.id,
      name: r.name,
      scope: r.data_scope,
      perms: Array.isArray(r.permissions) ? r.permissions : [],
      locked: !!r.locked,
      active: r.active !== false
    }));
  }

  async function saveRoleToDB(role) {
    if (!role || !role.id) {
      throw new Error("Role ID is missing.");
    }

    if (role.locked || role.name === "Main Lab Admin") {
      throw new Error("Locked role cannot be changed.");
    }

    const data = await apiRequest(
      ROLE_API + "/" + encodeURIComponent(role.id),
      {
        method: "PUT",
        body: JSON.stringify({
          dataScope: role.scope,
          permissions: Array.isArray(role.perms) ? role.perms : []
        })
      }
    );

    if (!data || data.ok !== true) {
      throw new Error("Unable to save role permissions.");
    }

    return data;
  }

  window.RayyanRolePermissionsDB = {
    getRoles: getRolesFromDB,
    saveRole: saveRoleToDB
  };

  console.log(
    "RAYYAN LAB Point #5 Roles & Permissions DB Adapter V1 loaded"
  );
})();