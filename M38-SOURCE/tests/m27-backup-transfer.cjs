const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const source = fs.readFileSync('web/app.js','utf8');
const functions = source.slice(source.indexOf('  async function uploadFile('),source.indexOf('  function sensorHealthPanel'));
const maximum = 4312 * 1024 * 1024;
async function main() {
  const calls = [];
  const chunks = [];
  const writer = {
    write: async bytes => chunks.push(Array.from(bytes)),
    close: async () => calls.push('close'),
    abort: async () => calls.push('abort')
  };
  const ctx = { state: {}, transferProgress() {}, handle: {createWritable: async () => writer},
    api: async (url, method, body) => {
      calls.push(url);
      if (url === '/updates/download') return body.offset === 0 ? {data_hex:'00ff',next_offset:2} : {data_hex:'aa',next_offset:3};
    }
  };
  vm.createContext(ctx);
  vm.runInContext(functions,ctx);
  await ctx.downloadTicket({id:'test',bytes:3},ctx.handle);
  assert.deepEqual(chunks,[[0,255],[170]]);
  assert.deepEqual(calls.slice(-2),['close','/updates/delete']);
  calls.length=0;
  await assert.rejects(ctx.downloadTicket({id:'large',bytes:maximum},ctx.handle),/offset mismatch/);
  assert.deepEqual(calls.slice(-2),['abort','/updates/delete']);
  calls.length=0;
  await assert.rejects(ctx.downloadTicket({id:'oversize',bytes:maximum+1},ctx.handle),/size is invalid/);
  assert.deepEqual(calls,[]);
  ctx.api = async (url,method,body) => {
    assert.equal(url,'/updates/upload');
    assert.equal(body.backup,true);
    assert.equal(body.expected_bytes,maximum);
    throw new Error('accepted by browser');
  };
  await assert.rejects(ctx.uploadFile({size:maximum},true),/accepted by browser/);
  await assert.rejects(ctx.uploadFile({size:maximum+1},true),/upload limit/);
  await assert.rejects(ctx.uploadFile({size:1024**3+1}),/upload limit/);
  console.log('Backup transfer boundaries, streamed bytes, abort and ticket cleanup passed.');
}
main().catch(e => {console.error(e);process.exitCode=1;});
