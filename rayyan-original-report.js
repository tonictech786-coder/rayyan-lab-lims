/* RAYYAN LAB ORIGINAL MAIN LAB RENDERER — QA INTEGRATION.
   The functions below are copied from the tested Main Lab index.html.
   Only the surrounding approved-database adapter is new. */
(function(global){'use strict';
let activeRecord=null;
let currentResults={};
const rayyanReportParameterCache=new Map();
const qrUrl=()=>global.__rayyanSecureQRImage||'';
function qrFallback(img){img.style.display='none';}
function todayDate(){return global.__rayyanApprovedDate||'—';}
function readResults(){return currentResults;}
function getTemplate(){return [];}
function parseRefRange(ref){
 const nums=(ref||"").match(/[\d.]+/g)||[];
 if(nums.length>=2)return {lo:Number(nums[0]),hi:Number(nums[1])};
 if((ref||"").includes("<")&&nums[0])return {lo:null,hi:Number(nums[0])};
 if((ref||"").includes(">")&&nums[0])return {lo:Number(nums[0]),hi:null};
 return {lo:null,hi:null};
}
function valueStatus(value,ref){
 const n=parseFloat(value); if(!Number.isFinite(n))return "Normal";
 const r=parseRefRange(ref);
 if(r.hi!==null&&n>r.hi)return "High";
 if(r.lo!==null&&n<r.lo)return "Low";
 return "Normal";
}
function graphPosition(value,ref){
 const n=parseFloat(value);if(!Number.isFinite(n))return null;
 const r=parseRefRange(ref);
 let lo=r.lo,hi=r.hi;
 if(lo===null&&hi!==null){lo=0;hi=hi*2}
 if(lo!==null&&hi===null){hi=lo*2}
 if(lo===null||hi===null||hi<=lo)return 50;
 return Math.max(2,Math.min(98,((n-lo)/(hi-lo))*50+25));
}
function escapeHtml(x){return String(x??"").replace(/[&<>"']/g,m=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[m]));}

function reportHeaderHtml(){
 return `<div class="letterhead-header"><img src="/rayyan_lab_letterhead_header.png" alt="RAYYAN LAB Letterhead"></div>
   <div class="report-meta">${patientInfoHtml(activeRecord.patientData||{},activeRecord.invoiceNo)}<div class="report-invoice"><b>Invoice No:</b> ${escapeHtml(activeRecord.invoiceNo)}</div><div class="invoice-separator-line"></div></div>`;
}
function reportFooterHtml(){
 return `<div class="report-footer-block">
     <div class="footer-physician-note">All results should be interpreted and correlated by physician</div>
     <div class="footer-electronic-box">Electronically verified Report,no signature(s) required.Not valid for legal proceeding.</div>
     <div class="footer-doctors">
       <div class="footer-doctor"><b>Dr.Umer Saeed Ansari</b><br>M.B.B.S,M.PHIL<br>(king Edward Medical College)<br>PHD Biochemistry<br>Consultant Pathologist</div>
       <div class="footer-doctor"><b>Dr.Saman Saeed</b><br>M.B.B.S(pb),M.Phil<br>Consultant Pathologist</div>
     </div>
     <div class="footer-contact">☎ 03334416493&nbsp;&nbsp;&nbsp; <span class="wa-icon">◉</span> 03219409941&nbsp;&nbsp;&nbsp; 📍 1183 1 D2 Green town bagrian chowk lahore</div>
   </div>`;
}
function fullResultGraphHtml(t, params, saved){
 const rows=[];
 params.forEach((p,i)=>{
   if(t._start!=null && (i<t._start || i>=t._end)) return;
   if(!p || p[0]==="__SUBHEADING__") return;
   const value=saved[t.key+"_"+i]?.result||"";
   if(!String(value).trim()) return;
   const st=valueStatus(value,p[2]);
   const pos=graphPosition(value,p[2]);
   const statusClass=st.toLowerCase();
   const statusText=st==="High"?"High":st==="Low"?"Low":"Normal";
   rows.push(`<div class="graph-row-v41"><div class="graph-test-v41">${escapeHtml(p[0])}</div><div class="graph-scale-v41"><span class="graph-zone-v41 graph-low-v41"></span><span class="graph-zone-v41 graph-normal-v41"></span><span class="graph-zone-v41 graph-high-v41"></span><span class="graph-boundary-v41 graph-boundary-low-v41"></span><span class="graph-boundary-v41 graph-boundary-high-v41"></span><span class="graph-marker-v41" style="left:${pos}%"></span></div><div class="graph-range-v41">${escapeHtml(p[2]||"—")}</div><div class="graph-value-v41 ${statusClass}">${escapeHtml(value)}</div><div class="graph-status-v41 ${statusClass}">${statusText}</div></div>`);
 });
 if(!rows.length) return "";
 return `<div class="full-result-graph-v41${/cbc|complete blood count/i.test(String(t.key||"")+" "+String(t.name||""))?" v179-cbc-graph":""}"><div class="full-result-graph-title-v41">Result Graph / Reference Indicator</div><div class="full-result-graph-head-v41"><span>TEST</span><span>REFERENCE INDICATOR</span><span>REFERENCE RANGE</span><span>RESULT</span><span>STATUS</span></div>${rows.join("")}</div>`;
}

function reportSectionHtml(t){
 const saved=readResults();
 const cacheKey=String(t.key||t.id||t.name);
 const params=rayyanReportParameterCache.get(cacheKey)||getTemplate(t.name);
 const isCBC=String(t.name).toLowerCase().includes("cbc");
 const start=t._start??0, end=t._end??params.length;
 const pData=activeRecord?.patientData||{};
 const trackingDigits=String(pData.mr||"").replace(/\D/g,"").slice(-6).padStart(6,"0");
 const now=new Date();
 const dateText=now.toLocaleDateString("en-GB",{day:"2-digit",month:"short",year:"numeric"});
 const timeText=now.toLocaleTimeString("en-US",{hour:"2-digit",minute:"2-digit"});
 const trackingId=`RT-${now.getFullYear()}-${trackingDigits}`;

 // The Result column is a single integrated panel: header/meta at the top,
 // followed directly by each test's result, flag arrow and mini reference graph.
 const resultHeader=`<div class="integrated-result-head">
   <div class="integrated-result-title">Result</div>
   <div class="integrated-result-meta"><span class="integrated-result-label">Patient Tracking ID</span><b>${escapeHtml(trackingId)}</b></div>
   <div class="integrated-result-meta"><span class="integrated-result-label">Date</span><span>${escapeHtml(dateText)}</span></div>
   <div class="integrated-result-meta"><span class="integrated-result-label">Time</span><span>${escapeHtml(timeText)}</span></div>
 </div>`;

 let html=`<div class="report-section"><h3>${escapeHtml(t.name)}${start>0?" (Continued)":""}</h3>`;
 html+=`<div class="result-table-wrap"><table class="report-table integrated-result-table"><colgroup><col style="width:43%"><col style="width:10%"><col style="width:29%"><col style="width:18%"></colgroup><thead>`;
 html+=`<tr><th>TEST</th><th>UNIT</th><th>REFERENCE RANGE</th><th class="result-col integrated-result-column-head">${resultHeader}</th></tr></thead><tbody>`;

 /*
   POINT 7 FINAL PACKING FIX
   Database CBC has no synthetic __SUBHEADING__ parameter.
   Insert Differential heading immediately before Neutrophils
   whenever at least one differential result is present.
 */
 const cbcDiffNames=new Set([
   "neutrophils",
   "lymphocytes",
   "monocytes",
   "eosinophils"
 ]);

 // Only consider the parameters assigned to THIS A4 continuation page.
 const hasCbcDiff=isCBC && params.some((dp,di)=>
   di>=start && di<end &&
   cbcDiffNames.has(String(dp?.[0]||"").trim().toLowerCase()) &&
   String(saved[t.key+"_"+di]?.result||"").trim()
 );

 let cbcDiffHeadingAdded=false;

 params.forEach((p,i)=>{
   // CRITICAL: the table must obey the same slice as the graph.
   // Without this, every CBC continuation page repeats all result rows.
   if(i<start || i>=end) return;
   if(!p) return;
   if(p[0]==="__SUBHEADING__"){
     if(isCBC && hasCbcDiff && !cbcDiffHeadingAdded){
       html+=`<tr class="cbc-diff-row"><td colspan="3">DIFFERENTIAL LEUKOCYTES COUNT:</td><td class="result-col diff-result-spacer"></td></tr>`;
       cbcDiffHeadingAdded=true;
     }
     return;
   }

   if(
     isCBC &&
     hasCbcDiff &&
     !cbcDiffHeadingAdded &&
     String(p[0]||"").trim().toLowerCase()==="neutrophils"
   ){
     html+=`<tr class="cbc-diff-row"><td colspan="3">DIFFERENTIAL LEUKOCYTES COUNT:</td><td class="result-col diff-result-spacer"></td></tr>`;
     cbcDiffHeadingAdded=true;
   }

   const value=saved[t.key+"_"+i]?.result||"";
   if(!String(value).trim()) return;
   const st=valueStatus(value,p[2]);
   const arrow=st==="High"?"↑":st==="Low"?"↓":"";
   const flagClass=st==="High"?"high":st==="Low"?"low":"";
   const displayValue=arrow?`<span class="result-arrow ${flagClass}">${arrow}</span><span class="result-value-only abnormal-result">${escapeHtml(value)}</span>`:`<span class="result-arrow"></span><span class="result-value-only">${escapeHtml(value)}</span>`;
   html+=`<tr><td>${escapeHtml(p[0])}</td><td>${escapeHtml(p[1]||"—")}</td><td>${escapeHtml(p[2]||"—")}</td><td class="result-col integrated-result-cell ${st.toLowerCase()}-cell"><span class="result-cell-content">${displayValue}</span></td></tr>`;
 });
 html+=`</tbody></table></div>`;
 html+=fullResultGraphHtml(t,params,saved);
 html+=`<div class="report-note"><b>Note:</b> Results are reported according to the laboratory reference ranges shown above. Clinical correlation is advised.</div></div>`;
 return html;
}

 function buildPackedReportPages(tests){
  const paper=document.getElementById('reportPreview');
  if(!paper)throw Error('QR report host missing');
  // Measure the actual A4 flex page, not the height of detached sections.
  // This accounts for letterhead, footer margins, table headings and CSS cascade.
  const measureHost=document.createElement('div');
  measureHost.className='qr-measure-host'+(paper.classList.contains('qr-cbc-graph-compact')?' qr-cbc-graph-compact':'')+(paper.classList.contains('qr-a4-compact')?' qr-a4-compact':'');
  measureHost.style.cssText='position:absolute;left:-20000px;top:0;width:210mm;visibility:hidden;pointer-events:none;';
  const makePage=group=>'<div class="report-page"><div class="report-page-main">'+reportHeaderHtml()+group.map(reportSectionHtml).join('')+'</div>'+reportFooterHtml()+'</div>';
  const previousId=paper.id;
  paper.id='reportPreviewLive';
  measureHost.id='reportPreview';
  document.body.appendChild(measureHost);
  const safePx=6;
  function fits(group){
   measureHost.innerHTML=makePage(group);
   const page=measureHost.querySelector('.report-page');
   const main=page.querySelector('.report-page-main');
   const footer=page.querySelector('.report-footer-block');
   const sections=[...main.querySelectorAll(':scope > .report-section')];
   const last=sections[sections.length-1];
   if(!last||!footer)return false;
   const lastBottom=last.getBoundingClientRect().bottom;
   const footerTop=footer.getBoundingClientRect().top;
   const pageBottom=page.getBoundingClientRect().bottom;
   const footerBottom=footer.getBoundingClientRect().bottom;
   return lastBottom+safePx<=footerTop && footerBottom<=pageBottom+1;
  }
  const groups=[];let current=[];
  const flush=()=>{if(current.length){groups.push(current);current=[];}};
  try{
   for(const t of tests){
    if(fits([...current,t])){current.push(t);continue;}
    flush();
    if(fits([t])){current=[t];continue;}
    const params=rayyanReportParameterCache.get(String(t.key||t.id||t.name))||[];
    if(!params.length)throw Error('Empty approved test');
    let start=0;
    while(start<params.length){
     let low=start+1,high=params.length,best=start;
     while(low<=high){
      const mid=Math.floor((low+high)/2);
      if(fits([{...t,_start:start,_end:mid}])){best=mid;low=mid+1;}
      else high=mid-1;
     }
     if(best===start)throw Error('Single approved parameter exceeds printable A4 capacity');
     groups.push([{...t,_start:start,_end:best}]);
     start=best;
    }
   }
   flush();
  }finally{
   measureHost.remove();paper.id=previousId;
  }
  paper.innerHTML=groups.map(makePage).join('');
 }

function patientInfoHtml(p,invoiceNo){
 if(!p)return "";
 const reg=p.regDate||"—", report=todayDate();
 return `<div class="patient-info-wrap"><div class="patient-info-grid">
 <div><b>Patient:</b> <span>${escapeHtml(((p.title||"")?((p.title||"")+" "):"")+(p.name||""))}</span></div>
 <div><b>Father/Husband:</b> <span>${escapeHtml(p.father||"—")}</span></div>
 <div><b>Age:</b> <span>${escapeHtml(p.age||"—")}</span></div>
 <div><b>Gender:</b> <span>${escapeHtml(p.gender||"—")}</span></div>
 <div><b>MR Number:</b> <span>${escapeHtml(p.mr)}</span></div>
 <div><b>Phone Number:</b> <span>${escapeHtml(p.phone||"—")}</span></div>
 <div><b>CNIC:</b> <span>${escapeHtml(p.cnic||"—")}</span></div>
 <div><b>Registration Location:</b> <span>${escapeHtml(p.regLocation||"Head Office")}</span></div>
 <div><b>Registration Date:</b> <span>${escapeHtml(reg)}</span></div>
 <div><b>Reporting Date:</b> <span>${escapeHtml(report)}</span></div>
 <div><b>Ref by:</b> <span>${escapeHtml(p.doctor||"—")}</span></div>
 </div><div class="patient-qr"><img src="${qrUrl(invoiceNo||'')}" alt="QR Code for Invoice ${escapeHtml(invoiceNo||'')}" onerror="qrFallback(this,'${escapeHtml(invoiceNo||'')}')" /></div></div>`;
}

function asText(v){return String(v??'').trim();}
function approvedDate(reports){const times=reports.flatMap(t=>[t.approved_at,...(t.results||[]).map(r=>r.approved_at)]).filter(Boolean).map(x=>new Date(x)).filter(d=>Number.isFinite(d.getTime()));return times.length?new Date(Math.max(...times.map(x=>x.getTime()))):null;}
function referenceFor(gender,r){const g=asText(gender).toLowerCase();if(g==='female')return r.ref_female||r.ref_male||r.ref_children||'';if(g==='children'||g==='child')return r.ref_children||r.ref_male||r.ref_female||'';return r.ref_male||r.ref_female||r.ref_children||'';}
async function render(reports,host,secureQR){
 if(!host||!Array.isArray(reports)||!reports.length)throw Error('No report data');
 const invoice=asText(reports[0].invoice_no),mr=asText(reports[0].mr_number);
 if(!invoice||!mr||reports.some(r=>asText(r.invoice_no)!==invoice||asText(r.mr_number)!==mr))throw Error('Mixed invoice/patient');
 if(!secureQR||!/^data:image\/svg\+xml;charset=utf-8,/.test(secureQR))throw Error('Secure QR image unavailable');
 global.__rayyanSecureQRImage=secureQR;
 const p=reports[0],date=approvedDate(reports);
 global.__rayyanApprovedDate=date?date.toLocaleDateString('en-GB'):'—';
 const patientData={name:p.patient_name,title:p.title||'',father:p.father_husband,age:p.age,gender:p.gender,mr:p.mr_number,phone:p.phone,cnic:p.cnic,regLocation:p.registration_location,regDate:p.registration_date?new Date(p.registration_date).toLocaleDateString('en-GB'):'—',doctor:p.ref_by};
 activeRecord={patientData,invoiceNo:invoice};currentResults={};rayyanReportParameterCache.clear();
 const interpretationEntries=[];
 const tests=reports.map((r,i)=>{
  const key='qr_approved_'+i;
  const params=[];
  for(const x of r.results||[]){
   if(!asText(x.result_value))continue;
   const idx=params.length;
   params.push([asText(x.parameter_name),asText(x.unit)||'—',referenceFor(p.gender,x)]);
   currentResults[key+'_'+idx]={result:asText(x.result_value),status:'approved'};
   if(asText(x.interpretation))interpretationEntries.push({test:asText(r.name),parameter:asText(x.parameter_name),content:asText(x.interpretation)});
  }
  if(!params.length)throw Error('Empty approved test');
  rayyanReportParameterCache.set(key,params);
  return {key,id:r.id,name:r.name};
 });
 // Keep original selector identity: Main Lab uses #reportPreview during measurement.
 if(host.id!=='reportPreview')throw Error('Original report host must be #reportPreview');
 await (document.fonts?.ready||Promise.resolve());
 const img=new Image();img.src='/rayyan_lab_letterhead_header.png';try{await img.decode();}catch(e){throw Error('Original letterhead unavailable');}
  // QR-only: retry with matched, compact A4 geometry if the first pass overflows.
  // Measurement host inherits this class so packing and final pages agree.
  host.classList.remove('qr-a4-compact');
   host.classList.add('qr-cbc-graph-compact');
  const findOverflow=()=>{
   const pages=[...host.querySelectorAll(':scope > .report-page')];
   const bad=[];
   pages.forEach((page,i)=>{
    const foot=page.querySelector(':scope > .report-footer-block');
    const main=page.querySelector(':scope > .report-page-main');
    const last=main?.querySelector(':scope > .report-section:last-child');
    if(!foot||!last||last.getBoundingClientRect().bottom>foot.getBoundingClientRect().top+1)
     bad.push({page:i+1,excessPx:foot&&last?Math.ceil(last.getBoundingClientRect().bottom-foot.getBoundingClientRect().top):null});
   });
   return {pages,bad};
  };

 function appendInterpretationPages(){
  if(!interpretationEntries.length)return;
  const tmp=document.createElement('div');
  tmp.style.cssText='position:absolute;left:-20000px;top:0;width:210mm;visibility:hidden;pointer-events:none;';
  tmp.className=host.className;
  document.body.appendChild(tmp);
  const safeText=raw=>{
   // Interpret saved rich text as markup, but render only inert plain text.
   // No HTML is inserted into the approved patient report.
   const d=document.createElement('div');
   const markup=String(raw||'').replace(/<br\s*\/?>/gi,'\n').replace(/<\/(?:p|div|li|ul|ol|h[1-6])\s*>/gi,'\n').replace(/<li(?:\s[^>]*)?>/gi,'• ');
   d.innerHTML=markup;
   return (d.textContent||'').replace(/\u00a0/g,' ').replace(/\n[ \t]+/g,'\n').trim();
  };
  const pageHtml=(title,body)=>'<div class="report-page"><div class="report-page-main">'+reportHeaderHtml()+
   '<div class="report-section"><h3>Interpretation</h3><div style="padding:12px 18px;font-size:12px;line-height:1.55;overflow-wrap:anywhere">'+
   '<b>'+escapeHtml(title)+'</b><div style="white-space:pre-wrap;margin-top:8px">'+escapeHtml(body)+'</div></div></div>'+
   '</div>'+reportFooterHtml()+'</div>';
  const fits=(title,body)=>{
   tmp.innerHTML=pageHtml(title,body);
   const p=tmp.querySelector('.report-page'),f=p.querySelector('.report-footer-block'),sec=p.querySelector('.report-section');
   return sec.getBoundingClientRect().bottom+6<=f.getBoundingClientRect().top&&
     f.getBoundingClientRect().bottom<=p.getBoundingClientRect().bottom+1;
  };
  try{
   for(const entry of interpretationEntries){
    const title=entry.test+' — '+entry.parameter;
    const words=safeText(entry.content).trim().split(/\s+/).filter(Boolean);
    let part='';
    for(const word of words){
     const candidate=part?part+' '+word:word;
     if(fits(title,candidate)){part=candidate;continue;}
     if(part){host.insertAdjacentHTML('beforeend',pageHtml(title,part));part='';}
     if(fits(title,word)){part=word;continue;}
     // Extremely long unbroken text is split to keep A4 geometry safe.
     let chunk='';
     for(const char of word){
      if(!fits(title,chunk+char)){if(!chunk)throw Error('Interpretation exceeds A4');host.insertAdjacentHTML('beforeend',pageHtml(title,chunk));chunk='';}
      chunk+=char;
     }
     part=chunk;
    }
    if(part)host.insertAdjacentHTML('beforeend',pageHtml(title,part));
   }
  }finally{tmp.remove();}
 }
  buildPackedReportPages(tests);
  let state=findOverflow();
  if(state.bad.length){
   host.classList.add('qr-a4-compact');
   buildPackedReportPages(tests);
   state=findOverflow();
  }
  if(!state.bad.length)appendInterpretationPages();
  state=findOverflow();
  host.dataset.paginationOverflow=state.bad.length?'true':'false';
  if(state.bad.length)console.warn('QR A4 fit diagnostic (no patient data):',state.bad);
  return {pages:state.pages.length,oversized:state.bad};
}
global.RayyanOriginalReport={render,version:'original-mainlab-renderer-qa'};
})(window);
