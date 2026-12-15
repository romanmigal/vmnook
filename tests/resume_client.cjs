'use strict';
// Exercise the exact embedded bootstrap and list call with a virtual clock.
// No browser state, network, guest, or real timers.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const edits=JSON.parse(fs.readFileSync(require('node:path').join(__dirname, '../src/gateway/edits.json')));
const script=edits['/'][0][1].match(/^<head><script>([\s\S]+)<\/script>$/)[1];
const call=Object.values(edits).flat().find(([before])=>before==='const result=await this.remote.session.list({});')[1];
async function run(delay){
  let now=0,send,read=0,fallback=0;
  const timers=[];
  const setTimeout=(fn,ms)=>timers.push({fn,at:now+ms});
  const advance=ms=>{
    now=ms;
    for(const entry of timers){
      if(entry.at<=ms&&!entry.done){ entry.done=true;entry.fn() }
    }
  };
  class Socket extends EventTarget { readyState=0; close(){this.readyState=3;this.dispatchEvent(new Event('close'))} }
  const fixture={
    location:new URL('https://fixture.invalid/'), performance:{now:()=>now}, URL,
    setTimeout,WebSocket:Socket, crypto:{randomUUID:()=> 'fixture'},
    AbortSignal:{timeout(ms){
      const abort=new AbortController();
      setTimeout(()=>abort.abort(),ms);
      return abort.signal;
    }},
    fetch(url,arg){
      assert.equal(url,'/api/session/list');
      assert.equal(arg.method,'POST');
      read++;
      return new Promise((resolve,reject)=>{
        arg.signal.addEventListener('abort',()=>reject(Error('timed out')),{once:true});
        send=()=>resolve({status:200,json:async()=>({rpcId:'fixture',result:{ok:true,value:{items:[1]}}})});
      });
    },
    remote:{session:{list:async()=>{fallback++;return undefined}}}
  };
  fixture.window=fixture.top=fixture;
  const sandbox=vm.createContext(fixture);
  vm.runInContext(script,sandbox,{timeout:1000});
  const socket=fixture.__bench06.socket('wss://fixture.invalid/api/remote.mux');
  assert.ok(socket);
  const result=vm.runInContext('(async()=>{'+call+' return result})()',sandbox,{timeout:1000});
  advance(delay);
  assert.equal(socket.readyState,0);
  const early=fixture.__bench06.flags().reason;
  socket.readyState=1;
  socket.dispatchEvent(new Event('open'));
  send();
  const response=await result;
  assert.equal(fallback,0,'unexpected second list call');
  assert.equal(early,undefined,'early deadline');
  assert.equal(response?.ok,true);
  assert.equal(read,1);
  assert.equal(fixture.__bench06.flags().served,true);
  fixture.__bench06.track('session/follow','s');
  const message=new Event('message');
  message.data=JSON.stringify({streamId:'s',value:{type:'snapshot'}});
  socket.dispatchEvent(message);
  assert.equal(fixture.__bench06.flags().reason,'snapshot');
  console.log('list once, no fallback, release on snapshot, virtual delay ms',delay);
}
(async()=>{for(const wait of [850,12050,145000]) await run(wait)})().catch(err=>{console.error(err);process.exitCode=1});
