import test from 'node:test';
import assert from 'node:assert/strict';
import { Domain } from '../lib/domain.js';
import { Store } from '../lib/store.js';

test('CG-234 reports per-asset freshness, site and reported network coverage without a security score', t => {
  const store = new Store(':memory:');
  t.after(() => store.close());
  const now = '2026-11-11T09:05:00.000Z';
  const d = new Domain(store, {clock:() => Date.parse(now)});
  store.run('INSERT INTO users VALUES (?,?,?,?,?)','admin','admin','fixture','admin',now);
  const agent = d.createSource('admin',{name:'Agent',source_type:'managed-agent',stale_seconds:60});
  const collector = d.createSource('admin',{name:'Collector',source_type:'network-collector',stale_seconds:60});
  const revoked = d.createSource('admin',{name:'Old collector',source_type:'network-collector',stale_seconds:60});
  const asset = name => ({external_id:name,hostname:name,os_family:'unknown',device_type:'unknown',addresses:[]});
  const event = (id,name,kind,details,observed_at=now) => ({event_id:id,kind,observed_at,asset:asset(name),details});
  const ingest = (source,...events) => d.ingest('admin',source.id,{schema_version:'cg.telemetry/1',events});
  const context = site => ({owner:{owner_id:'fixture',display_name:'Fixture'},business_service:'Fixture',site,data_sensitivity:'internal',service_criticality:'medium'});
  const firewall = (id,time) => ({batch_id:id,source_name:'Fixture',format:'iptables',lines:[
    `Nov 11 ${time} gw kernel: [1.0] UFW BLOCK IN=eth0 OUT= SRC=203.0.113.7 DST=192.0.2.2 PROTO=TCP SPT=40000 DPT=22`,
  ]});
  ingest(agent,event('A-agent','A','asset.observed',{}));
  ingest(collector,event('B-site','B','asset.context',context('west')),
    event('B-fw','B','log.batch',firewall('B-fw','09:00:00')),
    event('B-dns','B','log.batch',{batch_id:'B-dns',source_name:'Fixture',format:'dnsmasq',
      lines:['Nov 11 09:04:45 gw dnsmasq[12]: query[A] example.test from 192.0.2.2']}),
    event('B-flow','B','log.batch',{batch_id:'B-flow',source_name:'Fixture',format:'zeek-conn',
      lines:['#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto',
        `${Date.parse(now)/1000-5}\t192.0.2.2\t50000\t192.0.2.3\t443\ttcp`]}),
    event('B-identity','B','auth.failed',{account:'test-account',source_ip:'192.0.2.2',protocol:'web'}));
  ingest(agent,event('A-site','A','asset.context',context('east')),
    event('C-site','C','asset.context',context('east')),
    event('A-network','A','network.topology',{topology_id:'segment-1',source:'manual-import',nodes:[{node_id:'node-1'}],links:[]}));
  ingest(revoked,event('D-fw','D','log.batch',firewall('D-fw','09:04:45')));
  d.revokeSource('admin',revoked.id);
  const report = d.telemetryCoverage();
  const [a,b,c,old] = report.items;
  assert.equal(a.coverage_percent,20);
  assert.equal(a.network,'segment-1');
  assert.equal(b.network,null);
  assert.equal(b.coverage_percent,60);
  assert.equal(b.channels.flow.state,'current');
  assert.equal(b.channels.dns.state,'current');
  assert.equal(b.channels.identity.state,'current');
  assert.deepEqual(b.channels.firewall,{state:'stale',last_event_at:'2026-11-11T09:00:00.000Z'});
  assert.deepEqual(old.channels.firewall,{state:'revoked',last_event_at:'2026-11-11T09:04:45.000Z'});
  assert.deepEqual(c.channels.agent,{state:'no-record',last_event_at:null});
  assert.equal(report.sites.find(site=>site.site==='east').channels.agent.coverage_percent,50);
  assert.equal(report.networks.find(network=>network.network==='segment-1').channels.agent.coverage_percent,100);
  assert.equal(d.telemetryCoverage({q:'west',limit:1}).items[0].external_id,'B');
  assert.equal(d.telemetryCoverage({limit:1,offset:1}).items[0].external_id,'B');
  assert.equal(report.security_score,null);
});
