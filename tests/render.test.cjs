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
      SCAMALYTICS:{status:'ok',score:33,risk:'Medium',residential_proxy:false,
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
      IPQS:{status:'unavailable',error:'IPQS_API_KEY not configured'},
    },
    scores:{SCAMALYTICS:33,IPLOGS:95},
    factors:{proxy:{SCAMALYTICS:'Medium',IP2PROXY:true,IPLOGS:true}},
    network:{network_class:'Tor',looks_like_isp:false,country_match:true,
      country_codes:{IPinfo:'SE',IP2PROXY:'SE',IPLOGS:'SE',SCAMALYTICS:'SE'},
      evidence:['IP2PROXY usage: (ISP) Fixed Line ISP']},
    red_flags:[
      {key:'tor',source:'IP2PROXY + SCAMALYTICS + IPinfo + IPLOGS',
        label:'Tor — IP2Proxy: Tor (100); Scamalytics: Tor Exit Node; IPinfo: Tor; IPLogs: Tor',severity:'high'},
      {key:'blacklist',source:'SCAMALYTICS',
        label:'Blacklisted — Scamalytics: Firehol',severity:'high'},
    ],
    primary_verdict:{
      status:'flagged',label:'Flagged',passed:0,failed:4,unknown:2,
      failed_checks:['IPinfo','IP2Proxy','Scamalytics <15','Whoer Proxy'],
      unknown_checks:['Whoer.to VPN','Whoer.to blacklist'],
      checks:[
        {key:'ipinfo',label:'IPinfo',passed:false,detail:'Yes — VPN, Proxy, Tor'},
        {key:'ip2proxy',label:'IP2Proxy',passed:false,detail:'Tor (100)'},
        {key:'scamalytics',label:'Scamalytics <15',passed:false,detail:'33 (Medium) — cutoff is 15'},
        {key:'whoer_proxy',label:'Whoer Proxy',passed:false,detail:'Yes'},
        {key:'whoer_to_vpn',label:'Whoer.to VPN',passed:null,detail:'Unavailable'},
        {key:'whoer_to_blacklist',label:'Whoer.to blacklist',passed:null,detail:'Unavailable'},
      ],
    },
    coverage_notes:['IPQS: IPQS_API_KEY not configured'],
    sources:'Scamalytics + IP2Proxy + IPLogs + IPinfo + Whoer (direct lookups, no relay)',
  },
};

test('table and details show IP2Proxy and IPLogs alongside existing providers',()=>{
  const {rows,details}=render(torResult);
  assert.equal((rows.match(/<td/g)||[]).length,17);
  assert.match(rows,/Flagged/);
  assert.match(rows,/4 core failed/);
  assert.match(rows,/Tor \(100\)/);
  assert.match(rows,/<td class="copy" onclick='cp\("171\.25\.193\.25"\)' title="Click to copy full proxy">Tor \(100\)/);
  assert.match(rows,/ip2proxy\.com/);
  assert.match(rows,/Tor \(95\)/);
  assert.match(rows,/iplogs\.com/);
  assert.match(rows,/IPLOGS/);
  assert.match(rows,/2 found/);
  assert.match(rows,/partial/);
  assert.match(rows,/Not checked: IPQS: IPQS_API_KEY not configured/);
  assert.match(rows,/Scamalytics \+ IP2Proxy \+ IPLogs \+ IPinfo \+ Whoer/);
  assert.doesNotMatch(rows,/ASN|Organization|WHOIS|rdap\.org|Foreningen/);
  assert.match(details,/VPN \/ Proxy \(IP2Proxy\)/);
  assert.doesNotMatch(details,/<b>ASN<\/b>|<b>Organization<\/b>|<b>WHOIS \/ Network<\/b>|<h4>WHOIS<\/h4>|rdap\.org/);
  assert.match(details,/Network class/);
  assert.match(details,/Country match/);
  assert.match(details,/IPQS recent abuse/);
  assert.match(details,/Scamalytics Residential Proxy/);
  assert.match(details,/Scamalytics neighborhood/);
  assert.match(details,/External blacklists/);
  assert.match(details,/Firehol/);
  assert.match(details,/Primary verdict/);
  assert.match(details,/Primary checks \(take precedence\)/);
  assert.match(details,/IPinfo<\/b>: <span class="bad">Fail<\/span>/);
  assert.match(details,/Whoer\.to VPN<\/b>: <span class="warn">Unknown<\/span>/);
  assert.match(details,/Grouped warnings from available providers/);
  assert.match(details,/The primary checks above take precedence for the verdict\./);
  assert.match(details,/Tor — IP2Proxy: Tor \(100\)/);
  assert.match(details,/Coverage notes/);
  assert.match(details,/IPQS: IPQS_API_KEY not configured/);
  assert.match(details,/Network evidence/);
  assert.match(details,/<h4>IP2PROXY<\/h4>/);
  assert.match(details,/<h4>IPLOGS<\/h4>/);
  assert.match(details,/<h4>IPQS<\/h4>/);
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
        IPQS:{status:'unavailable',error:'IPQS_API_KEY not configured'},
      },
      scores:{SCAMALYTICS:0,IPLOGS:0},
      factors:{proxy:{SCAMALYTICS:'Low',IP2PROXY:null,IPLOGS:false}},
      red_flags:[],
      coverage_notes:['IPQS: IPQS_API_KEY not configured'],
      sources:'Scamalytics + IP2Proxy + IPLogs + IPinfo + Whoer (direct lookups, no relay)',
    },
  };
  const {rows,details}=render(result);
  assert.match(rows,/Clean \(0\) · fast/);
  assert.match(rows,/Quota fallback: fast mode/);
  assert.match(rows,/iplogs\.com/);
  assert.match(rows,/title="&lt;img src=x onerror=alert\(1\)&gt;"/);
  assert.match(rows,/None/);
  assert.match(rows,/partial/);
  assert.doesNotMatch(rows,/Click to copy full proxy">—/);
  assert.doesNotMatch(rows,/<img/);
  assert.doesNotMatch(details,/<img/);
  assert.match(details,/&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(details,/fast/);
  assert.match(details,/Red flags/);
  assert.match(details,/Coverage notes/);
  assert.match(details,/IPQS: IPQS_API_KEY not configured/);
  assert.match(details,/<h4>IP2PROXY<\/h4>/);
  assert.match(details,/<h4>IPLOGS<\/h4>/);
  assert.match(details,/<h4>IPQS<\/h4>/);
  assert.doesNotMatch(details,/<h4>WHOIS<\/h4>/);
});

test('red-flag labels and coverage notes are escaped in table title and details',()=>{
  const result={
    proxy:'8.8.8.8',status:'online',
    summary:{
      ip:'8.8.8.8',providers:{},scores:{},usage:{},
      red_flags:[{source:'<svg onload=alert(1)>',label:'<img src=x onerror=alert(1)>'}],
      coverage_notes:['IPQS: <script>alert(1)</script>'],
    },
  };
  const {rows,details}=render(result);
  assert.equal((rows.match(/<td/g)||[]).length,17);
  assert.match(rows,/1 found/);
  assert.match(rows,/partial/);
  assert.match(rows,/title="&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.doesNotMatch(rows,/<img/);
  assert.doesNotMatch(rows,/<svg/);
  assert.doesNotMatch(rows,/<script/);
  assert.doesNotMatch(details,/<img/);
  assert.doesNotMatch(details,/<svg/);
  assert.doesNotMatch(details,/<script/);
  assert.match(details,/&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(details,/&lt;svg onload=alert\(1\)&gt;/);
  assert.match(details,/&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
});

test('primary clean verdict takes precedence over secondary red flags',()=>{
  const result={
    proxy:'1.2.3.4:8080:user:pass',status:'online',
    summary:{
      ip:'1.2.3.4',ip_type:'ISP',
      providers:{
        WHOER:{status:'ok',proxy:false,risk_score:0,vpn_detected:false,
          whoer_to_blacklisted:false,whoer_to_blacklist_reasons:[]},
      },
      red_flags:[
        {key:'vpn_proxy',source:'IPLOGS',
          label:'VPN / proxy — IPLogs: Proxy',severity:'high'},
      ],
      primary_verdict:{
        status:'clean',label:'Clean',passed:6,failed:0,unknown:0,checks:[
          {key:'ipinfo',label:'IPinfo',passed:true,detail:'No'},
          {key:'ip2proxy',label:'IP2Proxy',passed:true,detail:'No'},
          {key:'scamalytics',label:'Scamalytics <15',passed:true,
            detail:'5 (Low) — below 15'},
          {key:'whoer_proxy',label:'Whoer Proxy',passed:true,
            detail:'No (risk 0)'},
          {key:'whoer_to_vpn',label:'Whoer.to VPN',passed:true,
            detail:'No - PPPoE (MTU 1492)'},
          {key:'whoer_to_blacklist',label:'Whoer.to blacklist',passed:true,
            detail:'No'},
        ],
      },
    },
  };
  const {rows,details}=render(result);
  assert.equal((rows.match(/<td/g)||[]).length,17);
  assert.match(rows,/>Clean<span class="src">1 secondary flag<\/span>/);
  assert.match(details,/1 secondary flag\(s\)/);
  assert.match(details,/IPinfo<\/b>: <span class="ok">Pass<\/span>/);
  assert.match(details,/Whoer\.to blacklist<\/b>: <span class="ok">Pass<\/span>/);
  assert.match(details,/IPLogs: Proxy/);
});

test('whoer.to blacklist appears in table, details, primary checks and red flags',()=>{
  const result={
    proxy:'1.2.3.4:8080:user:pass',status:'online',
    summary:{
      ip:'1.2.3.4',
      providers:{
        WHOER:{status:'ok',proxy:false,risk_score:0,vpn_detected:false,
          whoer_to_blacklisted:true,
          whoer_to_blacklist_reasons:['unauthenticated SMTP / Illegal exploits']},
      },
      red_flags:[
        {key:'blacklist',source:'WHOER.TO',
          label:'Blacklisted — Whoer.to: blacklisted (unauthenticated SMTP / Illegal exploits)',
          severity:'high'},
      ],
      primary_verdict:{
        status:'flagged',label:'Flagged',passed:5,failed:1,unknown:0,
        failed_checks:['Whoer.to blacklist'],
        checks:[
          {key:'ipinfo',label:'IPinfo',passed:true,detail:'No'},
          {key:'ip2proxy',label:'IP2Proxy',passed:true,detail:'No'},
          {key:'scamalytics',label:'Scamalytics <15',passed:true,
            detail:'5 (Low) — below 15'},
          {key:'whoer_proxy',label:'Whoer Proxy',passed:true,
            detail:'No (risk 0)'},
          {key:'whoer_to_vpn',label:'Whoer.to VPN',passed:true,
            detail:'No - PPPoE (MTU 1492)'},
          {key:'whoer_to_blacklist',label:'Whoer.to blacklist',passed:false,
            detail:'Yes (unauthenticated SMTP / Illegal exploits)'},
        ],
      },
    },
  };
  const {rows,details}=render(result);
  assert.equal((rows.match(/<td/g)||[]).length,17);
  assert.match(rows,/Flagged/);
  assert.match(rows,/1 core failed/);
  assert.match(rows,/title="Whoer\.to blacklist: Yes — unauthenticated SMTP \/ Illegal exploits"/);
  assert.match(rows,/blacklisted/);
  assert.match(details,/Whoer\.to blacklist/);
  assert.match(details,/unauthenticated SMTP \/ Illegal exploits/);
  assert.match(details,/Whoer\.to blacklist<\/b>: <span class="bad">Fail<\/span> — Yes \(unauthenticated SMTP \/ Illegal exploits\)/);
  assert.match(details,/Blacklisted — Whoer\.to: blacklisted \(unauthenticated SMTP \/ Illegal exploits\)/);
});
