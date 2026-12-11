export const prowlerScope = {provider:'aws',account:'000000000012',run_ref:'synthetic-run'};
export const prowlerReport = [
  {
    class_uid:2004,
    metadata:{version:'1.3.0',product:{uid:'prowler',version:'5.3.0'},event_code:'synthetic_check'},
    cloud:{provider:'aws',account:{uid:prowlerScope.account},region:'synthetic-region'},
    status_code:'FAIL',
    finding_info:{uid:'synthetic-finding',description:'PRIVATE-FIXTURE'},
    resources:[{data:{sensitive:'PRIVATE-FIXTURE'}}]
  }
];
