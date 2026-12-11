export const collectionPlan={
  source:'aws-cloudtrail-data',currency:'USD',monthly_limit:100,storage_limit_gib:10,
  poll_seconds:300,requests_per_poll:3,retention_days:30,credential_mode:'temporary-read-only',max_session_seconds:3600,
  scopes:[{
    account_ref:'000000000016',region:'us-east-1',available_requests_per_minute:10,events_per_day:10000,avg_event_bytes:1000,
    prices:{ingest:0.1,storage:0.03,api:0.01,egress:0.09}
  }]
};
