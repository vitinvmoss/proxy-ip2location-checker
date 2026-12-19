const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const script=fs.readFileSync(path.join(__dirname,'../templates/index.html'),'utf8')
  .match(/<script>([\s\S]*?)<\/script>/)[1];

function render(result){
  const elements=new Map();
  const element=selector=>{
    if(!elements.has(selector))elements.set(selector,{
      value:'',textContent:'',innerHTML:'',disabled:false,style:{},onclick:null,
    });
    return elements.get(selector);
  };
  const context=vm.createContext({
    document:{querySelector:element},
    navigator:{clipboard:{writeText:async()=>{}}},
    AbortController,
    Date,
    setTimeout:()=>0,
    clearTimeout:()=>{},
    fetch:async()=>({ok:true,status:200,json:async()=>({})}),
  });
  vm.runInContext(script+`\nresults=${JSON.stringify([result])};render();`,context);
  const rows=element('#rows').innerHTML;
  vm.runInContext('details(0)',context);
  return {rows,details:element('#body').innerHTML};
}

const torResult={
  proxy:'171.25.193.25',status:'online',
  summary:{
    ip:'171.25.193.25',asn:'AS198093',
    organization:'Foreningen for digitala fri- och rattigheter',
    country_code:'SE',country:'Sweden',region:'Stockholm',city:'Stockholm',
    ip_type:'Tor',usage:{IPLOGS:'Tor'},
    providers:{
      IPinfo:{status:'ok',privacy:{vpn:true,proxy:true,tor:true,relay:false,hosting:false},
        anonymization:{residential_proxy:false}},
      SCAMALYTICS:{status:'ok',score:33,risk:'Medium'},
      VPNAPI:{status:'ok',label:'Yes (VPN / Tor / Proxy)',detected:true,
        vpn:true,proxy:true,tor:true,relay:false,mode:'official-api'},
      IPLOGS:{status:'ok',label:'Tor (95)',verdict:'vpn_detected',score:0.95,
        score_100:95,is_vpn:true,is_proxy:true,is_tor:true,is_relay:false,
        is_hosting:false,fast:false,mode:null,probed:true,
        top_signal:'tor_exit: Published Tor exit relay',rate_limit_remaining:1992},
      WHOER:{status:'ok',proxy:true},
    },
    scores:{SCAMALYTICS:33,IPLOGS:95},
    factors:{proxy:{SCAMALYTICS:'Medium',VPNAPI:true,IPLOGS:true}},
    sources:'Scamalytics + VPNAPI + IPLogs + IPinfo + Whoer (direct lookups, no relay)',
  },
};

test('table and details show VPNAPI and IPLogs alongside existing providers',()=>{
  const {rows,details}=render(torResult);
  assert.equal((rows.match(/<td/g)||[]).length,17);
  assert.match(rows,/Yes \(VPN \/ Tor \/ Proxy\)/);
  assert.match(rows,/<td class="copy" onclick='cp\("171\.25\.193\.25"\)' title="Click to copy full proxy">Yes \(VPN \/ Tor \/ Proxy\)/);
  assert.match(rows,/vpnapi\.io/);
  assert.match(rows,/Tor \(95\)/);
  assert.match(rows,/iplogs\.com/);
  assert.match(rows,/IPLOGS/);
  assert.match(rows,/Scamalytics \+ VPNAPI \+ IPLogs \+ IPinfo \+ Whoer/);
  assert.match(details,/VPN \/ Proxy \(VPNAPI\)/);
  assert.match(details,/<h4>VPNAPI<\/h4>/);
  assert.match(details,/<h4>IPLOGS<\/h4>/);
  assert.doesNotMatch(rows,/IP2Location|IP2LOCATION/);
  assert.doesNotMatch(details,/IP2Location|IP2LOCATION/);
});

test('unavailable VPNAPI and fast IPLogs are marked and errors are escaped',()=>{
  const result={
    proxy:'8.8.8.8',status:'online',
    summary:{
      ip:'8.8.8.8',asn:'AS15169',organization:'Google LLC',
      country_code:'US',country:'United States',ip_type:'Data Center',
      usage:{IPinfo:'Data Center'},
      providers:{
        IPinfo:{status:'ok',privacy:{hosting:true},
          anonymization:{residential_proxy:false}},
        SCAMALYTICS:{status:'ok',score:0,risk:'Low'},
        VPNAPI:{status:'unavailable',error:'<img src=x onerror=alert(1)>',
          label:null,detected:null},
        IPLOGS:{status:'ok',label:'Clean (0) · fast',verdict:'clean',score:0,
          score_100:0,is_vpn:false,is_proxy:false,is_tor:false,is_relay:false,
          is_hosting:true,fast:true,mode:'fast',probed:false},
        WHOER:{status:'ok',proxy:false},
      },
      scores:{SCAMALYTICS:0,IPLOGS:0},
      factors:{proxy:{SCAMALYTICS:'Low',VPNAPI:null,IPLOGS:false}},
      sources:'Scamalytics + VPNAPI + IPLogs + IPinfo + Whoer (direct lookups, no relay)',
    },
  };
  const {rows,details}=render(result);
  assert.match(rows,/Clean \(0\) · fast/);
  assert.match(rows,/Quota fallback: fast mode/);
  assert.match(rows,/iplogs\.com/);
  assert.match(rows,/title="&lt;img src=x onerror=alert\(1\)&gt;"/);
  assert.doesNotMatch(rows,/Click to copy full proxy">—/);
  assert.doesNotMatch(rows,/<img/);
  assert.doesNotMatch(details,/<img/);
  assert.match(details,/&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(details,/fast/);
  assert.match(details,/<h4>VPNAPI<\/h4>/);
  assert.match(details,/<h4>IPLOGS<\/h4>/);
});
