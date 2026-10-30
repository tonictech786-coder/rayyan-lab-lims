(async function(){'use strict';
const host=document.getElementById('reportPreview'),message=document.getElementById('qrMessage'),print=document.getElementById('qrPrint');
const token=location.hash.slice(1),download=document.getElementById('qrDownload'),share=document.getElementById('qrShare');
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
  print.hidden=true;if(download)download.hidden=true;if(share)share.hidden=true;
  host.dataset.qaOverflow='true';
  return;
 }
 message.hidden=true;print.hidden=false;print.addEventListener('click',()=>window.print());
 const pdfUrl='/api/report-qr-pdf/'+encodeURIComponent(token);
 const getPdf=async()=>{const resp=await fetch(pdfUrl,{cache:'no-store',credentials:'omit'});if(!resp.ok)throw Error('PDF service unavailable');const blob=await resp.blob();if(blob.type!=='application/pdf'||blob.size<1000)throw Error('Invalid PDF');return blob;};
 const savePdf=blob=>{const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='RAYYAN_LAB_Report.pdf';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);};
 if(download){download.hidden=false;download.addEventListener('click',async()=>{download.disabled=true;try{savePdf(await getPdf());}catch(e){message.textContent='PDF service unavailable. Please contact RAYYAN LAB.';message.hidden=false;}finally{download.disabled=false;}});}
 if(share){share.hidden=false;share.addEventListener('click',async()=>{share.disabled=true;try{const blob=await getPdf();const file=new File([blob],'RAYYAN_LAB_Report.pdf',{type:'application/pdf'});if(navigator.canShare?.({files:[file]}))await navigator.share({files:[file],title:'RAYYAN LAB Report'});else savePdf(blob);}catch(e){if(e.name!=='AbortError'){message.textContent='PDF sharing unavailable. Try Generate PDF.';message.hidden=false;}}finally{share.disabled=false;}});}

}catch(e){host.replaceChildren();message.textContent='This approved report cannot be displayed. Please contact RAYYAN LAB.';console.error('QR QA:',e.message);}
})();