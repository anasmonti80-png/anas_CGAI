const channels = ['agent', 'flow', 'dns', 'identity', 'firewall'];
const percent = (count, total) => total ? Math.round(100 * count / total) : null;

export function telemetryCoverage(store, now) {
  const assets = store.all(`
    SELECT a.id, a.external_id, a.hostname,
           (SELECT json_extract(e.payload, '$.details.site') FROM events e
            WHERE e.asset_id=a.id AND e.kind='asset.context' AND e.observed_at<=?
            ORDER BY e.observed_at DESC,e.received_at DESC,e.id DESC LIMIT 1) site,
           (SELECT json_extract(e.payload, '$.details.topology_id') FROM events e JOIN sources s ON s.id=e.source_id
            WHERE e.asset_id=a.id AND e.kind='network.topology' AND s.revoked=0 AND e.observed_at<=?
            ORDER BY e.observed_at DESC,e.received_at DESC,e.id DESC LIMIT 1) network
    FROM assets a ORDER BY a.external_id,a.id`, now, now);
  const signals = store.all(`
    WITH observations AS (
      SELECT e.asset_id,e.source_id,'agent' channel,e.observed_at at
      FROM events e JOIN sources s ON s.id=e.source_id
      WHERE e.kind IN ('asset.observed','agent.inventory_report') AND s.kind='managed-agent'
      UNION ALL
      SELECT e.asset_id,e.source_id,'identity',e.observed_at
      FROM events e WHERE e.kind='auth.failed'
      UNION ALL
      SELECT e.asset_id,e.source_id,'identity',json_extract(r.value,'$.at')
      FROM events e JOIN json_each(e.payload,'$.details.signins') r
      WHERE e.kind='identity.signin_activity'
      UNION ALL
      SELECT e.asset_id,e.source_id,json_extract(r.value,'$.category'),json_extract(r.value,'$.time')
      FROM events e JOIN json_each(e.payload,'$.details.records') r
      WHERE e.kind='log.batch' AND json_extract(r.value,'$.category') IN ('flow','dns','firewall')
    )
    SELECT o.asset_id,o.channel,MAX(o.at) at,s.revoked,s.stale_seconds FROM observations o
    JOIN sources s ON s.id=o.source_id
    WHERE o.at<=? GROUP BY o.asset_id,o.channel,o.source_id`, now);
  const byAsset = new Map(assets.map(asset => [asset.id, Object.fromEntries(channels.map(channel => [
    channel, {state:'no-record', last_event_at:null},
  ]))]));
  const nowMs = Date.parse(now);
  const rank = {'no-record':0, revoked:1, stale:2, current:3};
  for (const signal of signals) {
    const atMs = Date.parse(signal.at);
    if (!Number.isFinite(atMs) || atMs > nowMs) continue;
    const channel = byAsset.get(signal.asset_id)?.[signal.channel];
    if (!channel) continue;
    const state = signal.revoked ? 'revoked' : nowMs - atMs > signal.stale_seconds * 1000 ? 'stale' : 'current';
    if (rank[state] > rank[channel.state]) channel.state = state;
    if (!channel.last_event_at || signal.at > channel.last_event_at) channel.last_event_at = signal.at;
  }
  const sites = new Map(), networks = new Map();
  const include = (groups, key, dims, asset) => {
    if (!groups.has(key)) groups.set(key, {...dims, assets:0, channels:Object.fromEntries(channels.map(channel => [
      channel, {current:0, stale:0, revoked:0, 'no-record':0, last_event_at:null},
    ]))});
    const group = groups.get(key);
    group.assets++;
    for (const [channel, result] of Object.entries(asset.channels)) {
      const counts = group.channels[channel];
      counts[result.state]++;
      if (result.last_event_at && (!counts.last_event_at || result.last_event_at > counts.last_event_at)) counts.last_event_at = result.last_event_at;
    }
  };
  for (const asset of assets) {
    asset.channels = byAsset.get(asset.id);
    asset.coverage_percent = percent(Object.values(asset.channels).filter(result => result.state === 'current').length, channels.length);
    include(sites, asset.site, {site:asset.site}, asset);
    include(networks, JSON.stringify([asset.site, asset.network]), {site:asset.site, network:asset.network}, asset);
  }
  const summarize = groups => [...groups.values()].map(group => {
    for (const counts of Object.values(group.channels)) counts.coverage_percent = percent(counts.current, group.assets);
    return group;
  });
  return {assets, sites:summarize(sites), networks:summarize(networks)};
}
