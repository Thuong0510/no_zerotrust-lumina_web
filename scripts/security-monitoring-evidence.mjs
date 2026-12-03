// Reproducible local evidence only. All database work is routed through tests/embedded.ts.
import {spawn} from 'node:child_process';
import {mkdir,writeFile,readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import path from 'node:path';
const directory=path.resolve('docs/security-monitoring/evidence/local');
await mkdir(directory,{recursive:true});
const npm=process.env.npm_execpath||path.join(path.dirname(process.execPath),'node_modules/npm/bin/npm-cli.js');
async function sourceSnapshot(){
  const {readdir}=await import('node:fs/promises');const files=[];
  async function walk(root){for(const entry of await readdir(root,{withFileTypes:true})){const file=path.join(root,entry.name);if(entry.isDirectory())await walk(file);else if(/\.(?:ts|tsx|mjs|sql|css|svg)$/.test(file))files.push(file);}}
  for(const root of ['api','backend','frontend/src','frontend/public','shared','tests','scripts','database'])await walk(root);
  files.push('package.json','package-lock.json','tsconfig.json','vercel.json','frontend/vite.config.ts','frontend/index.html','.env.example','.env.vercel.example','.gitignore');
  const result={};for(const file of [...new Set(files)].sort())result[file.replaceAll('\\','/')]=createHash('sha256').update(await readFile(file)).digest('hex');return result;
}
const inputs=await sourceSnapshot();
const chunks=[];const start=new Date().toISOString();
const exitCode=await new Promise((resolve,reject)=>{
  const child=spawn(process.execPath,[npm,'test'],{env:{...process.env,MONITORING_EVIDENCE_DIR:directory,DOTENV_CONFIG_PATH:'.nonexistent-monitoring-evidence-env',SMTP_HOST:''},stdio:['ignore','pipe','pipe']});
  child.stdout.on('data',c=>chunks.push(c));child.stderr.on('data',c=>chunks.push(c));child.on('error',reject);child.on('exit',(code)=>resolve(code??1));
});
const output=Buffer.concat(chunks);await writeFile(path.join(directory,'npm-test.txt'),output);
const files={};
for(const file of ['npm-test.txt','monitoring-unit.json','monitoring-integration.json','monitoring-ui.json']) {
  try{files[file]=createHash('sha256').update(await readFile(path.join(directory,file))).digest('hex');}catch{/* A failed suite may not have emitted its report. */}
}
const inputsUnchanged=JSON.stringify(inputs)===JSON.stringify(await sourceSnapshot());
const manifest={command:'npm test',startedAt:start,finishedAt:new Date().toISOString(),node:process.version,exitCode,inputsUnchanged,environment:'Local disposable PGlite + jsdom; no production/cloud/real SMTP; fixtures are not attack experiment data',sha256:files,sourceSha256:inputs};
await writeFile(path.join(directory,'manifest.json'),JSON.stringify(manifest,null,2)+'\n');
console.log(JSON.stringify({...manifest,sourceSha256:`${Object.keys(inputs).length} source files recorded in manifest.json`},null,2));
if(exitCode!==0||!inputsUnchanged){console.error(output.toString().slice(-6000));process.exitCode=1;}
