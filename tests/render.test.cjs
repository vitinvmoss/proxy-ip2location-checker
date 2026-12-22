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
      SCAMALYTICS:{status:'ok',score:33,risk:'Medium',residential_proxy:true,
        last_proxy_provider:'Tor exit nodes',residential_score:100,
        neighborhood_risk:33,neighborhood_isp:'Example ISP',
        external_blacklists:{Firehol:true,Spamhaus:false},is_blacklisted_external:true},
      IP2PROXY:{status:'ok',label:'Tor (100)',detected:true,proxy_type:'TOR',
        proxy_type_label:'Tor',fraud_score:100,country:'Sweden',
        country_code:'SE',region:'Stockholm',city:'Stockholm',
        isp:'Foreningen for digitala fri- och rattigheter',
        last_seen:'1 day ago'},
      IPLOGS:{status:'ok',label:'Tor (95)',verdict:'vpn_detected',score:0.95,
        score_100:95,is_vpn:true,is_proxy:true,is_tor:true,is_relay:false,
        is_hosting:false,fast:false,mode:null,probed:true,
        top_signal:'tor_exit: Published Tor exit relay',rate_limit_remaining:1992},
      WHOER:{status:'ok',proxy:true},
      WHOIS:{status:'ok',registrant:'Foreningen for digitala fri- och rattigheter',
        type:'ASSIGNED PI',cidr:'171.25.193.0/24',network_type:'Tor',source:'rdap.org'},
      IPQS:{status:'unavailable',error:'IPQS_API_KEY not configured'},
    },
    scores:{SCAMALYTICS:33,IPLOGS:95},
    factors:{proxy:{SCAMALYTICS:'Medium',IP2PROXY:true,IPLOGS:true}},
    whois:{registrant:'Foreningen for digitala fri- och rattigheter',
      type:'ASSIGNED PI',cidr:'171.25.193.0/24',network_type:'Tor'},
    network:{network_class:'Tor',looks_like_isp:false,country_match:true,
      country_codes:{IPinfo:'SE',IP2PROXY:'SE',IPLOGS:'SE',SCAMALYTICS:'SE',WHOIS:'SE'},
      evidence:['IP2PROXY usage: (ISP) Fixed Line ISP','WHOIS registrant: Foreningen']},
    red_flags:[
      {key:'ip2proxy_detected',source:'IP2PROXY',label:'Tor (100)',severity:'high'},
      {key:'iplogs_detected',source:'IPLOGS',label:'Tor (95)',severity:'high'},
    ],
    red_flags_note:'IPQS: IPQS_API_KEY not configured',
    sources:'Scamalytics + IP2Proxy + IPLogs + IPinfo + Whoer + RDAP/WHOIS (direct lookups, no relay)',
  },
};

test('table and details show IP2Proxy and IPLogs alongside existing providers',()=>{
  const {rows,details}=render(torResult);
  assert.equal((rows.match(/<td/g)||[]).length,19);
  assert.match(rows,/Tor \(100\)/);
  assert.match(rows,/<td class="copy" onclick='cp\("171\.25\.193\.25"\)' title="Click to copy full proxy">Tor \(100\)/);
  assert.match(rows,/ip2proxy\.com/);
  assert.match(rows,/Tor \(95\)/);
  assert.match(rows,/iplogs\.com/);
  assert.match(rows,/IPLOGS/);
  assert.match(rows,/Foreningen for digitala fri- och rattigheter/);
  assert.match(rows,/rdap\.org · Tor/);
  assert.match(rows,/2 found/);
  assert.match(rows,/partial/);
  assert.match(rows,/IPQS_API_KEY not configured/);
  assert.match(rows,/Scamalytics \+ IP2Proxy \+ IPLogs \+ IPinfo \+ Whoer/);
  assert.match(details,/VPN \/ Proxy \(IP2Proxy\)/);
  assert.match(details,/WHOIS \/ Network/);
  assert.match(details,/Network class/);
  assert.match(details,/Country match/);
  assert.match(details,/IPQS recent abuse/);
  assert.match(details,/Scamalytics Residential Proxy/);
  assert.match(details,/Scamalytics neighborhood/);
  assert.match(details,/External blacklists/);
  assert.match(details,/Firehol/);
  assert.match(details,/Network evidence/);
  assert.match(details,/<h4>IP2PROXY<\/h4>/);
  assert.match(details,/<h4>IPLOGS<\/h4>/);
  assert.match(details,/<h4>WHOIS<\/h4>/);
  assert.match(details,/<h4>IPQS<\/h4>/);
  assert.match(details,/IPQS_API_KEY not configured/);
  assert.doesNotMatch(rows,/VPNAPI|vpnapi/);
  assert.doesNotMatch(details,/VPNAPI|vpnapi/);
  assert.doesNotMatch(rows,/IP2Location|IP2LOCATION/);
  assert.doesNotMatch(details,/IP2Location|IP2LOCATION/);
});

test('unavailable IP2Proxy and fast IPLogs are marked and errors are escaped',()=>{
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
        IP2PROXY:{status:'unavailable',error:'<img src=x onerror=alert(1)>',
          label:null,detected:null},
        IPLOGS:{status:'ok',label:'Clean (0) · fast',verdict:'clean',score:0,
          score_100:0,is_vpn:false,is_proxy:false,is_tor:false,is_relay:false,
          is_hosting:true,fast:true,mode:'fast',probed:false},
        WHOER:{status:'ok',proxy:false},
        WHOIS:{status:'unavailable',error:'<b>WHOIS blocked</b>'},
        IPQS:{status:'unavailable',error:'IPQS_API_KEY not configured'},
      },
      scores:{SCAMALYTICS:0,IPLOGS:0},
      factors:{proxy:{SCAMALYTICS:'Low',IP2PROXY:null,IPLOGS:false}},
      red_flags:[],
      red_flags_note:'IPQS: IPQS_API_KEY not configured',
      sources:'Scamalytics + IP2Proxy + IPLogs + IPinfo + Whoer + RDAP/WHOIS (direct lookups, no relay)',
    },
  };
  const {rows,details}=render(result);
  assert.match(rows,/Clean \(0\) · fast/);
  assert.match(rows,/Quota fallback: fast mode/);
  assert.match(rows,/iplogs\.com/);
  assert.match(rows,/title="&lt;img src=x onerror=alert\(1\)&gt;"/);
  assert.match(rows,/title="&lt;b&gt;WHOIS blocked&lt;\/b&gt;"/);
  assert.match(rows,/None/);
  assert.match(rows,/partial/);
  assert.doesNotMatch(rows,/Click to copy full proxy">—/);
  assert.doesNotMatch(rows,/<img/);
  assert.doesNotMatch(details,/<img/);
  assert.doesNotMatch(details,/<b>WHOIS blocked<\/b>/);
  assert.match(details,/&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(details,/fast/);
  assert.match(details,/Red flags/);
  assert.match(details,/IPQS: IPQS_API_KEY not configured/);
  assert.match(details,/<h4>IP2PROXY<\/h4>/);
  assert.match(details,/<h4>IPLOGS<\/h4>/);
  assert.match(details,/<h4>WHOIS<\/h4>/);
  assert.match(details,/<h4>IPQS<\/h4>/);
});

test('red-flag labels are escaped in the table title and details list',()=>{
  const result={
    proxy:'8.8.8.8',status:'online',
    summary:{
      ip:'8.8.8.8',providers:{},scores:{},usage:{},
      red_flags:[{source:'<svg onload=alert(1)>',label:'<img src=x onerror=alert(1)>'}],
    },
  };
  const {rows,details}=render(result);
  assert.equal((rows.match(/<td/g)||[]).length,19);
  assert.match(rows,/1 found/);
  assert.match(rows,/title="&lt;img src=x onerror=alert\(1\)&gt;"/);
  assert.doesNotMatch(rows,/<img/);
  assert.doesNotMatch(rows,/<svg/);
  assert.doesNotMatch(details,/<img/);
  assert.doesNotMatch(details,/<svg/);
  assert.match(details,/&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(details,/&lt;svg onload=alert\(1\)&gt;/);
});
