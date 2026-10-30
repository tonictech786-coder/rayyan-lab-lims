(async function(){'use strict';
const host=document.getElementById('reportPreview'),message=document.getElementById('qrMessage'),print=document.getElementById('qrPrint');
const token=location.hash.slice(1);
if(!/^[a-f0-9]{64}$/.test(token)){message.textContent='Invalid report link';return;}
try{
 const response=await fetch('/api/report-qr/'+encodeURIComponent(token),{credentials:'omit',cache:'no-store'});
 if(!response.ok)throw Error('Report unavailable');
 const data=await response.json();
 if(!data.ok||!data.patient||!Array.isArray(data.tests)||!data.tests.length)throw Error('Report unavailable');
 const url=location.origin+'/r/#'+token;
 if(typeof window.rayyanDynamicQR!=='function')throw Error('QR encoder unavailable');
 const qrImage=window.rayyanDynamicQR(url);
 const reports=data.tests.map(t=>({...data.patient,...t,invoice_no:data.patient.invoice_no,mr_number:data.patient.mr_number}));
 const result=await window.RayyanOriginalReport.render(reports,host,qrImage);
 if(result.oversized.length){
  // Temporary QA only: preserve rendered DOM for geometric inspection.
  // Do not expose patient data to console or enable printing.
  const details=[...host.querySelectorAll(':scope > .report-page')].map((page,i)=>{
   const foot=page.querySelector(':scope > .report-footer-block');
   const main=page.querySelector(':scope > .report-page-main');
   const last=main?.querySelector(':scope > .report-section:last-child');
   const sections=main?.querySelectorAll(':scope > .report-section').length||0;
   const gap=foot&&last?Math.round(foot.getBoundingClientRect().top-last.getBoundingClientRect().bottom):null;
   return {page:i+1,sections,footerGapPx:gap};
  });
  console.warn('QR A4 geometry (no patient data):',details);
  message.textContent='QA ONLY: A4 layout overflow. Printing disabled until corrected.';
  message.hidden=false;
  print.hidden=true;
  host.dataset.qaOverflow='true';
  return;
 }
 message.hidden=true;print.hidden=false;print.addEventListener('click',()=>window.print());
 host.dataset.pdfReady='true';
 const download=document.getElementById('qrDownloadPdf'),share=document.getElementById('qrSharePdf');
 const pdfUrl='/api/report-qr-pdf/'+encodeURIComponent(token);
 const getPdf=async()=>{const r=await fetch(pdfUrl,{cache:'no-store',credentials:'omit'});if(!r.ok)throw Error('PDF unavailable');const b=await r.blob();if(b.type!=='application/pdf'||b.size<1000)throw Error('Invalid PDF');return b;};
 const savePdf=b=>{const u=URL.createObjectURL(b),a=document.createElement('a');a.href=u;a.download='RAYYAN_LAB_Report.pdf';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),60000);};
 if(download){download.hidden=false;download.onclick=async()=>{download.disabled=true;try{savePdf(await getPdf());}catch(e){message.textContent='PDF download temporarily unavailable.';message.hidden=false;}finally{download.disabled=false;}};}
 if(share){share.hidden=false;share.onclick=async()=>{share.disabled=true;try{const b=await getPdf(),f=new File([b],'RAYYAN_LAB_Report.pdf',{type:'application/pdf'});if(navigator.canShare?.({files:[f]}))await navigator.share({files:[f],title:'RAYYAN LAB Report'});else savePdf(b);}catch(e){if(e.name!=='AbortError'){message.textContent='PDF sharing unavailable. Try Download PDF.';message.hidden=false;}}finally{share.disabled=false;}};}
}catch(e){host.replaceChildren();message.textContent='This approved report cannot be displayed. Please contact RAYYAN LAB.';console.error('QR QA:',e.message);}
})();