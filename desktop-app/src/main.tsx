import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import "./style.css";

type Snapshot = {
  phase: string; queue_id: number | null; mode: string; selection: string; verified_bytes: number;
  total_bytes: number; startup_bytes: number; stored_bytes: number;
  cache_hit_bytes: number; verified_rate: number; eta_seconds: number | null; message: string;
};
type RateSettings = {operator_limit_kib:number|null;selected_kib:number|null;effective_kib:number|null};
type CatalogEntry = {package:string; publisher:string; title:string; distribution:string};
type QueueEntry = {id:number; mode:"demo"|"independent"; selection:"startup"|"all"; profile_digest:string|null};
const initial: Snapshot = {phase:"idle",queue_id:null, mode:"", selection:"", verified_bytes:0,
  total_bytes:0, startup_bytes:0, stored_bytes:0, cache_hit_bytes:0, verified_rate:0, eta_seconds:null,
  message:"Choose an independent package to get started."};
const pages = ["Overview", "Library", "Downloads", "Security", "Settings"] as const;
type Page = typeof pages[number];
const fmt = (n:number) => n >= 1024**3 ? (n/1024**3).toFixed(2)+" GiB" :
  n >= 1024**2 ? (n/1024**2).toFixed(2)+" MiB" : n >= 1024 ? (n/1024).toFixed(1)+" KiB" : n+" B";

function App() {
  const [page,setPage]=useState<Page>("Overview");
  const [snapshot,setSnapshot]=useState(initial);
  const [provisioned,setProvisioned]=useState(false);
  const [online,setOnline]=useState(false);
  const [error,setError]=useState("");
  const [starting,setStarting]=useState(false);
  const [queue,setQueue]=useState<QueueEntry[]>([]);
  const [queueError,setQueueError]=useState("");
  const [queueBusy,setQueueBusy]=useState(false);
  const [catalog,setCatalog]=useState<CatalogEntry[]>([]);
  const [catalogError,setCatalogError]=useState("");
  const [rate,setRate]=useState<RateSettings|null>(null);
  const [rateInput,setRateInput]=useState("2048");
  const [rateError,setRateError]=useState("");
  const [rateBusy,setRateBusy]=useState(false);
  const busy=starting || snapshot.phase==="running" || snapshot.phase==="stopping";
  useEffect(()=>{
    let active=true;
    let timer:ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const [s,p]=await Promise.all([invoke<Snapshot>("status"),invoke<boolean>("provisioned")]);
        if(active){setSnapshot(s);setProvisioned(p);setOnline(true);}
        try {
          const entries=await invoke<QueueEntry[]>("queue_list");
          if(active){setQueue(entries);setQueueError("");}
        } catch(e) {if(active)setQueueError(String(e));}
        try {
          const entries=await invoke<CatalogEntry[]>("catalog_list");
          if(active){setCatalog(entries);setCatalogError("");}
        }catch(e){if(active){setCatalog([]);setCatalogError(String(e));}}
      } catch {
        if(active){setOnline(false);setError("Native FluxByte engine unavailable. No transfers can start.");}
      } finally {
        if(active) timer=setTimeout(poll,350);
      }
    }
    void poll();
    return()=>{active=false;clearTimeout(timer);};
  },[]);
  useEffect(()=>{
    if(page!=="Settings"||!online)return;
    let active=true;
    void invoke<RateSettings>("rate_get").then(s=>{if(active){setRate(s);setRateInput(String(s.selected_kib===null?Math.min(2048,s.operator_limit_kib??2048):(s.effective_kib??s.selected_kib)));setRateError("");}}).catch(e=>{if(active){setRate(null);setRateError(String(e));}});
    return()=>{active=false;};
  },[page,online]);
  async function saveRate(rateKib:number|null){
    setRateBusy(true);setRateError("");
    try{setRate(await invoke<RateSettings>("rate_set",{rateKib}));}
    catch(e){setRateError(String(e));}
    finally{setRateBusy(false);}
  }
  async function start(mode:"demo"|"independent", selection:"startup"|"all") {
    setError("");setStarting(true);setPage("Downloads");
    try {await invoke("start",{mode,selection});setSnapshot(await invoke<Snapshot>("status"));}
    catch(e){setError(String(e));}
    finally{setStarting(false);}
  }
  async function queueAction(command:"queue_add"|"queue_start"|"queue_remove",args:Record<string,unknown>) {
    setError("");setQueueBusy(true);
    if(command==="queue_start"){setStarting(true);setPage("Downloads");}
    try{
      await invoke(command,args);
      setQueue(await invoke<QueueEntry[]>("queue_list"));
      setSnapshot(await invoke<Snapshot>("status"));
    }catch(e){setError(String(e));}
    finally{setQueueBusy(false);if(command==="queue_start")setStarting(false);}
  }
  async function stop() {
    try{await invoke("cancel");setSnapshot(await invoke<Snapshot>("status"));}
    catch(e){setError(String(e));}
  }
  const percent=snapshot.total_bytes ? Math.min(100,100*snapshot.verified_bytes/snapshot.total_bytes) : 0;
  const ready=snapshot.startup_bytes>0 && snapshot.verified_bytes>=snapshot.startup_bytes &&
    ["running","stopping","complete"].includes(snapshot.phase);
  const download=<section className="card transfer" aria-label="Transfer status">
    <div className="section-top"><div><span className="eyebrow">TRANSFER</span>
      <h2>{snapshot.mode==="demo"?"Offline asset demo":snapshot.mode==="independent"?"Independent package":"No active transfer"}</h2>
    </div><span className={"status "+snapshot.phase}>{snapshot.phase}</span></div>
    <progress max={100} value={percent} aria-label="Verified download progress" aria-valuetext={percent.toFixed(0)+"% verified"}/>
    <div className="metricline"><strong role="status" aria-label={percent.toFixed(0)+"% verified"}>{percent.toFixed(0)}% verified</strong><span>{fmt(snapshot.verified_bytes)} / {fmt(snapshot.total_bytes)}</span></div>
    <p role="status" aria-live="polite" aria-label={snapshot.message}>{snapshot.message}</p>
    {ready && <p className="good">Startup assets verified · external game launching is disabled</p>}
    <div className="stats"><div><span>New verified bytes</span><strong>{fmt(snapshot.stored_bytes)}</strong></div><div><span>Reused cache bytes</span><strong>{fmt(snapshot.cache_hit_bytes)}</strong></div></div>
    <div className="stats"><div><span>Average verified transfer rate</span><strong>{snapshot.verified_rate>0?fmt(snapshot.verified_rate)+"/s":"—"}</strong></div><div><span>Estimated remaining time</span><strong>{snapshot.eta_seconds===null?"—":snapshot.eta_seconds<60?snapshot.eta_seconds+" s":Math.ceil(snapshot.eta_seconds/60)+" min"}</strong></div></div>
    {!busy && snapshot.phase==="cancelled" && (snapshot.mode==="demo" || snapshot.mode==="independent") && (snapshot.selection==="startup" || snapshot.selection==="all") && <button disabled={!online} onClick={()=>void (snapshot.queue_id!==null ? queueAction("queue_start",{id:snapshot.queue_id}) : start(snapshot.mode as "demo"|"independent",snapshot.selection as "startup"|"all"))}>Resume verified transfer</button>}
    {busy && <button className="secondary" disabled={!online || snapshot.phase==="stopping"} onClick={()=>void stop()}>Stop transfer</button>}
  </section>;
  const queuePanel=<section className="card" aria-label="Persistent download queue">
    <div className="section-top"><div><span className="eyebrow">SAVED DOWNLOADS</span><h2>Download queue</h2></div><span>{queue.length} pending</span></div>
    <p>Saved across restarts. Start a job explicitly; nothing starts automatically. Failed, stopped or interrupted jobs stay queued.</p>
    {queueError ? <p role="alert">Queue unavailable: {queueError}</p> : queue.length===0 ? <p className="muted">No saved downloads yet.</p> :
      <ol>{queue.map(job=><li key={job.id}>
        <strong>{job.mode==="demo"?"Offline asset demo":"Independent package"} · {job.selection==="startup"?"Startup assets":"All assets"}</strong>
        <div className="actions">
          <button disabled={!online||busy||queueBusy||(job.mode==="independent"&&!provisioned)} onClick={()=>void queueAction("queue_start",{id:job.id})}>Start saved download {job.id}</button>
          <button className="secondary" disabled={!online||busy||queueBusy} onClick={()=>void queueAction("queue_remove",{id:job.id})}>Remove saved download {job.id}</button>
        </div>
      </li>)}</ol>}
  </section>;
  const catalogPanel=<section className="card" aria-label="Signed publisher catalog"><span className="eyebrow">SIGNED INDEPENDENT CONTENT</span><h2>Publisher catalog</h2><p>Locally provisioned, signed metadata only. Listing is not permission to download or redistribute. A matching trusted profile and current approval are required.</p>{catalogError?<p role="alert">{catalogError}</p>:catalog.length===0?<p className="muted">No verified catalog entries.</p>:<ul>{catalog.map(e=><li key={e.package}><strong>{e.title}</strong> · {e.publisher} ({e.package})</li>)}</ul>}</section>;
  const library=<div className="library">
    <section className="card"><div className="art"><span>01 / LOCAL DEMO</span><b>FLUX<span>BYTE</span></b><small>GENERATED ASSETS · 4 MiB</small></div>
      <h2>Offline streaming demo</h2><p>Explore startup-first delivery with locally generated data. No network or gaming account required.</p>
      <div className="actions"><button disabled={!online||busy} onClick={()=>void start("demo","startup")}>Prepare startup</button><button className="secondary" disabled={!online||busy} onClick={()=>void start("demo","all")}>Get all assets</button></div>
      <div className="actions"><button className="secondary" disabled={!online||queueBusy||!!queueError} onClick={()=>void queueAction("queue_add",{mode:"demo",selection:"startup"})}>Queue demo startup</button><button className="secondary" disabled={!online||queueBusy||!!queueError} onClick={()=>void queueAction("queue_add",{mode:"demo",selection:"all"})}>Queue all demo assets</button></div></section>
    <section className="card"><span className="eyebrow">PUBLISHER CONTENT</span><h2>Independent package</h2>
      <p>{provisioned?"A local profile and catalog are configured. Their signatures, exact content binding, authorization and sources are checked before transfer.":"A trusted independent package profile and signed catalog are required."}</p>
      <div className="actions"><button disabled={!online||busy||!provisioned} onClick={()=>void start("independent","startup")}>Prepare startup</button><button className="secondary" disabled={!online||busy||!provisioned} onClick={()=>void start("independent","all")}>Get all assets</button></div>
      <div className="actions"><button className="secondary" disabled={!online||queueBusy||!!queueError||!provisioned} onClick={()=>void queueAction("queue_add",{mode:"independent",selection:"startup"})}>Queue independent startup</button><button className="secondary" disabled={!online||queueBusy||!!queueError||!provisioned} onClick={()=>void queueAction("queue_add",{mode:"independent",selection:"all"})}>Queue all independent assets</button></div>
    </section></div>;
  const rateValue=Number(rateInput);
  const rateValid=/^[0-9]+$/.test(rateInput)&&Number.isSafeInteger(rateValue)&&rateValue>=256&&rateValue<=(rate?.operator_limit_kib??1048576);
  const ratePanel=<section className="card" aria-label="Download rate settings">
    <span className="eyebrow">DOWNLOAD PREFERENCES</span><h2>Download bandwidth</h2>
    <p>Limit verified-content download payload for the next authorized transfer. This preference is saved across restarts. It does not limit total network traffic or the offline demo.</p>
    {rateError&&<p role="alert">{rateError}</p>}
    {rate&&<><dl><dt>Operator ceiling</dt><dd>{rate.operator_limit_kib===null?"Not configured":rate.operator_limit_kib+" KiB/s"}</dd><dt>Effective next-transfer limit</dt><dd role="status" aria-label={rate.effective_kib===null?"Download rate unrestricted":"Download rate "+rate.effective_kib+" KiB/s"}>{rate.effective_kib===null?"Unrestricted":rate.effective_kib+" KiB/s"}</dd></dl>
      {rate.selected_kib!==null&&rate.operator_limit_kib!==null&&rate.selected_kib>rate.operator_limit_kib&&<p className="muted">Saved preference: {rate.selected_kib} KiB/s. The current operator ceiling takes precedence.</p>}
      <label htmlFor="download-rate">Download limit (KiB/s)</label>
      <div className="actions rate-controls"><input id="download-rate" aria-label="Download limit (KiB/s)" type="number" min={256} max={rate.operator_limit_kib??1048576} step={1} value={rateInput} onChange={e=>setRateInput(e.target.value)} disabled={!online||busy||rateBusy}/>
      <button disabled={!online||busy||rateBusy||!rateValid} onClick={()=>void saveRate(rateValue)}>Apply download limit</button>
      <button className="secondary" disabled={!online||busy||rateBusy} onClick={()=>void saveRate(null)}>Use operator default</button></div>
      <p className="muted">Allowed range: 256–{rate.operator_limit_kib??1048576} KiB/s. Stop an active transfer before making changes.</p>
    </>}
  </section>;
  return <div className="shell">
    <aside><div className="brand"><span className="mark">F</span><div>FLUXBYTE<small>DESKTOP / ALPHA</small></div></div>
      <nav aria-label="Main navigation">{pages.map(p=><button key={p} aria-current={page===p?"page":undefined} onClick={()=>setPage(p)}>{p}</button>)}</nav>
      <div className="sidefoot"><span className={online?"dot":"dot offline"}/>{online?"Native engine connected":"Engine unavailable"}<small>Independent content only</small></div>
    </aside>
    <main><header><div><span className="eyebrow">PROGRESSIVE DELIVERY</span><h1>{page}</h1></div><span className="pill">Experimental build</span></header>
      {error && <p className="error" role="alert">{error} <button className="textbutton" onClick={()=>setError("")}>Dismiss</button></p>}
      {page==="Overview" && <><section className="hero"><span className="eyebrow">START BEFORE THE DOWNLOAD ENDS</span><h2>Less waiting.<br/>More possibilities.</h2><p>Verified startup assets first. Explore progressive delivery without connecting a gaming account.</p><button disabled={!online||busy} onClick={()=>void start("demo","startup")}>Try the offline demo</button></section>{download}</>}
      {page==="Library" && <>{catalogPanel}{library}</>}
      {page==="Downloads" && <>{download}{queuePanel}<p className="muted">Stop preserves completed verified chunks. Resume revalidates authorization and reuses those chunks. Rate is verified new payload per second; ETA is approximate. Demo cache lasts for this app session.</p>{library}</>}
      {page==="Security" && <section className="card"><span className="eyebrow">FAIL-CLOSED BY DESIGN</span><h2>Gaming accounts stay out of scope</h2><p>External content requires a verified publisher manifest and signed independent-content approval registry. The Rust engine checks permissions before accessing sources.</p><dl><dt>Commercial launchers and protected titles</dt><dd>Unsupported</dd><dt>Account login or credential collection</dt><dd>Not implemented</dd><dt>Process injection, DRM or anti-cheat interaction</dt><dd>Not implemented</dd><dt>Public peer networking</dt><dd>Disabled in desktop</dd><dt>Active download authorization</dt><dd>Local signed registry rechecked during transfer</dd><dt>Cross-process cache ownership</dt><dd>Exclusive external session lease</dd><dt>Security certification</dt><dd>Not certified</dd></dl></section>}
      {page==="Settings" && <>{ratePanel}<section className="card"><h2>Application settings</h2><dl><dt>Package profile</dt><dd>{provisioned?"Configured; verified on use":"Not configured"}</dd><dt>Offline demo cache</dt><dd>Temporary, isolated per session</dd><dt>External cache</dt><dd>Operator provisioned and policy checked</dd><dt>Automatic updates</dt><dd>Disabled until signed updater is ready</dd><dt>Telemetry</dt><dd>No telemetry implemented</dd></dl><p>No administrator privileges, launcher credentials, driver installation or game launching is required by this desktop app.</p></section></>}
      <footer>FluxByte 0.1.0 · Experimental independent-content prototype · No platform approval claimed</footer>
    </main>
  </div>;
}
createRoot(document.getElementById("root")!).render(<App/>);
