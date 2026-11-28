const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const script=fs.readFileSync(path.join(__dirname,'../templates/index.html'),'utf8').match(/<script>([\s\S]*?)<\/script>/)[1];

function harness(responses){
 const elements=new Map(),timers=new Map();let timerId=0,requests=0,now=0;
 const element=selector=>{
  if(!elements.has(selector))elements.set(selector,{value:'8.8.8.8',textContent:'',innerHTML:'',disabled:false,style:{}});
  return elements.get(selector);
 };
 const context=vm.createContext({
  document:{querySelector:element},AbortController,
  Date:class extends Date{static now(){return now}},
  setTimeout:(callback,delay)=>{const id=++timerId;timers.set(id,{callback,delay});return id},
  clearTimeout:id=>timers.delete(id),
  fetch:async(url,options)=>{
   requests++;const next=responses.shift();
   if(!next)throw Error('Unexpected request: '+url);
   if(typeof next==='function')return next(url,options);
   if(next instanceof Error)throw next;
   return {ok:next.status<400,status:next.status,json:async()=>next.body};
  },
 });
 vm.runInContext(script,context);
 return {
  element,timers,get requests(){return requests},
  start:()=>element('#go').onclick(),
  clear:()=>element('#clear').onclick(),
  setNow:value=>{now=value},
  async tick(delay){
   const entry=[...timers].find(([,timer])=>timer.delay===delay);
   assert.ok(entry,`Expected ${delay}ms timer`);
   timers.delete(entry[0]);await entry[1].callback();
  },
 };
}
const start={status:200,body:{job_id:'test',total:1}};
const done={status:200,body:{status:'done',completed:1,total:1,results:[{proxy:'8.8.8.8',status:'online'}]}};
const flush=()=>new Promise(resolve=>setImmediate(resolve));

test('old results behavior hides unfinished proxies and adds completed rows',async()=>{
 const h=harness([start,
  {status:200,body:{status:'running',completed:0,total:2,results:[
   {proxy:'first-proxy',status:'detecting'},
   {proxy:'second-proxy',status:'checking'},
  ]}},
  {status:200,body:{status:'running',completed:1,total:2,results:[
   {proxy:'first-proxy',status:'online'},
   {proxy:'second-proxy',status:'checking'},
  ]}},
 ]);
 await h.start();
 assert.equal(h.element('#rows').innerHTML,'');
 assert.match(h.element('#status').textContent,/Checking 0\/2/);
 await h.tick(1000);await flush();
 assert.match(h.element('#rows').innerHTML,/first-proxy/);
 assert.doesNotMatch(h.element('#rows').innerHTML,/second-proxy|detecting|checking/);
 assert.equal(h.element('#count').textContent,'1/2 completed');
 assert.match(h.element('#status').textContent,/Checking 1\/2/);
 h.clear();
});

test('missing in-memory job stops polling and unlocks the button',async()=>{
 const h=harness([start,{status:404,body:{error:'Job not found.'}}]);
 await h.start();
 assert.equal(h.element('#go').disabled,false);
 assert.match(h.element('#status').textContent,/server restarted/);
 assert.equal(h.timers.size,0);
});

test('expired authentication has a clear terminal message',async()=>{
 const h=harness([start,{status:401,body:{error:'Authentication required.'}}]);
 await h.start();
 assert.equal(h.element('#go').disabled,false);
 assert.match(h.element('#status').textContent,/login expired/);
});

test('temporary network failure retries the same job and completes',async()=>{
 const h=harness([start,new TypeError('Failed to fetch'),done]);
 await h.start();
 assert.match(h.element('#status').textContent,/Retrying 1\/5/);
 assert.equal(h.element('#go').disabled,true);
 await h.tick(2000);await flush();
 assert.equal(h.requests,3);
 assert.equal(h.element('#status').textContent,'Done');
 assert.equal(h.element('#go').disabled,false);
});

test('persistent network failure stops after five retries',async()=>{
 const h=harness([start,...Array.from({length:6},()=>new Error('offline'))]);
 await h.start();
 for(let i=0;i<5;i++){await h.tick(2000);await flush()}
 assert.equal(h.requests,7);
 assert.equal(h.element('#go').disabled,false);
 assert.match(h.element('#status').textContent,/after 5 retries/);
 assert.equal(h.timers.size,0);
});

test('hung status request aborts and goes through the retry path',async()=>{
 const h=harness([start,(_,options)=>new Promise((resolve,reject)=>{
  options.signal.addEventListener('abort',()=>reject(Object.assign(new Error('timeout'),{name:'AbortError'})));
 })]);
 const running=h.start();await flush();
 await h.tick(20000);await running;
 assert.match(h.element('#status').textContent,/Retrying 1\/5/);
 h.clear();
});

test('no overlapping polls and clearing rejects stale responses',async()=>{
 let resolveRequest;
 const h=harness([start,()=>new Promise(resolve=>{resolveRequest=resolve})]);
 const running=h.start();await flush();
 assert.equal(h.requests,2);
 assert.equal([...h.timers.values()].filter(timer=>timer.delay===1000).length,0);
 h.clear();
 resolveRequest({ok:true,status:200,json:async()=>done.body});
 await running;
 assert.equal(h.element('#rows').innerHTML,'');
 assert.equal(h.element('#status').textContent,'');
 assert.equal(h.timers.size,0);
});

test('worker failure is terminal and keeps partial results',async()=>{
 const h=harness([start,{status:200,body:{...done.body,status:'failed',error:'Check stopped: worker error'}}]);
 await h.start();
 assert.equal(h.element('#go').disabled,false);
 assert.match(h.element('#status').textContent,/worker error/);
 assert.match(h.element('#rows').innerHTML,/8\.8\.8\.8/);
});

test('overall deadline also stops a job that keeps returning running',async()=>{
 const h=harness([start,{status:200,body:{status:'running',completed:0,total:1,results:[{proxy:'8.8.8.8',status:'detecting'}]}}]);
 await h.start();h.setNow(10*60*1000+1);
 await h.tick(1000);
 assert.equal(h.element('#go').disabled,false);
 assert.match(h.element('#status').textContent,/10 minutes/);
 assert.equal(h.requests,2);
});
