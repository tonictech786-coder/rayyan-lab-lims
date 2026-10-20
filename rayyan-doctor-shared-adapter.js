(function(global){'use strict';
const text=v=>String(v??'').trim();
async function renderApproved(report,host,secureQrUrl){
 if(!report||!Array.isArray(report.results)||!report.results.length)throw Error('Approved report has no results');
 if(!text(report.invoice_no)||!text(report.mr_number))throw Error('Invoice and MR required');
 if(!report.results.some(x=>text(x.result_value)))throw Error('Approved results are empty');
 if(!global.RayyanOriginalReport?.render||typeof global.rayyanDynamicQR!=='function')throw Error('Shared report engine not loaded');
 if(!secureQrUrl||!secureQrUrl.startsWith('https://'))throw Error('Secure report QR link unavailable');
 const qr=global.rayyanDynamicQR(secureQrUrl);
 if(!qr?.startsWith('data:image/svg+xml'))throw Error('Secure QR unavailable');
 host.replaceChildren();
 try{
  const result=await global.RayyanOriginalReport.render([{...report,name:report.test_name}],host,qr);
  if(result.oversized?.length||host.dataset.paginationOverflow==='true')throw Error('Report exceeds A4 print area');
  return result;
 }catch(err){host.replaceChildren();throw err;}
}
global.RayyanDoctorShared={renderApproved};
})(window);
