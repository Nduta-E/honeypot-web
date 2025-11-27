// interactive frontend prototype (dummy interactivity + simulated live feed)

document.addEventListener('DOMContentLoaded', () => {
  // UI elements
  const navBtns = document.querySelectorAll('.nav-btn');
  const pages = document.querySelectorAll('.page');
  const searchInput = document.getElementById('search');
  const clearSearch = document.getElementById('clear-search');
  const logsBody = document.getElementById('logs-body');
  const feedList = document.getElementById('feed');
  const recentFlags = document.getElementById('recent-flags');
  const hpState = document.getElementById('hp-state');
  const flagCountEl = document.getElementById('flag-count');
  const totalCountEl = document.getElementById('total-count');
  const seedBtn = document.getElementById('seed-btn');
  const simulateBtn = document.getElementById('simulate-btn');
  const ttlChartCtx = document.getElementById('ttlChart').getContext('2d');
  const thresholdInput = document.getElementById('threshold');
  const windowInput = document.getElementById('window');

  // app state (frontend only)
  let hpActive = false;
  let nextId = 1;
  let events = []; // {id,ts,src,dst,ttl,flagged,reason}
  let feed = []; // simple list of latest strings
  let simulateInterval = null;

  // chart setup (ttl histogram bins)
  const bins = Array.from({length:9}, (_,i)=>i); // 9 bins
  const binLabels = ['0-15','16-31','32-47','48-63','64-79','80-95','96-127','128-191','192-255'];
  const chart = new Chart(ttlChartCtx, {
    type: 'bar',
    data: { labels: binLabels, datasets: [{ label: 'TTL count', data: bins.map(_=>0) }] },
    options: { responsive:true, maintainAspectRatio:false, scales:{y:{beginAtZero:true}} }
  });

  // navigation
  navBtns.forEach(b => b.addEventListener('click', e=>{
    navBtns.forEach(x=>x.classList.remove('active'));
    b.classList.add('active');
    const page = b.dataset.page;
    pages.forEach(p => p.id===page ? p.classList.add('active-page') : p.classList.remove('active-page'));
  }));

  // search + clear
  function renderAll() {
    renderLogs();
    renderFeed();
    renderStats();
    renderRecentFlags();
    updateChart();
  }

  clearSearch.addEventListener('click', ()=>{
    searchInput.value='';
    renderAll();
  });

  searchInput.addEventListener('input', ()=> renderAll());

  // seed sample
  seedBtn.addEventListener('click', ()=>{
    seedSample();
    showToast('Sample data loaded');
  });

  // ---------- BACKEND INTEGRATION (SSE + start/stop) ---------- 
  let sse = null;

async function startHoneypot() {
  try {
    const res = await fetch('/api/honeypot/start', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({generate:true}) });
    const j = await res.json();
    if (res.ok) {
      showToast('Honeypot started');
      openSSE();
      document.getElementById('simulate-btn').textContent = 'Stop Honeypot';
    } else {
      showToast('Start failed: ' + (j.status || JSON.stringify(j)));
    }
  } catch (e) {
    console.error(e);
    showToast('Start error (check server)');
  }
}

async function stopHoneypot() {
  try {
    const res = await fetch('/api/honeypot/stop', { method: 'POST' });
    await res.json();
    showToast('Honeypot stopped');
    closeSSE();
    document.getElementById('simulate-btn').textContent = 'Start Honeypot';
  } catch (e) {
    console.error(e);
    showToast('Stop error');
  }
}

function openSSE() {
  if (sse) return;
  sse = new EventSource('/stream');
  sse.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg && msg.event) {
        const e = msg.event;
        const reason =
          (e.reason && String(e.reason)) ||
          (e.flagged ? 'flagged by sniffer' : '');

        createEvent({src: e.src, dst: e.dst, ttl: e.ttl, reason: reason});
      }
    } catch (err) {
      console.error('SSE parse error', err);
    }
  };
  sse.onerror = (err) => {
    console.error('SSE error', err);
    showToast('Connection to server lost');
    closeSSE();
  };
}

function closeSSE() {
  if (!sse) return;
  try {
    sse.close();
  } catch (e) {}
  sse = null;
}

// attach to the simulate button (if not already attached)
const simBtn = document.getElementById('simulate-btn');
if (simBtn) {
  simBtn.addEventListener('click', () => {
    const txt = simBtn.textContent.toLowerCase();
    if (txt.includes('start') || txt.includes('simulate')) startHoneypot();
    else stopHoneypot();
  });
}

  // TTL filter apply
  document.getElementById('apply-ttl')?.addEventListener('click', ()=>{
    renderLogs();
  });

  document.getElementById('clear-data')?.addEventListener('click', ()=>{
    events = []; feed = []; nextId = 1;
    showToast('Data cleared');
    renderAll();
  });

  document.getElementById('export-csv')?.addEventListener('click', exportCSV);

  document.getElementById('save-settings')?.addEventListener('click', ()=>{
    showToast('Settings saved (frontend demo)');
  });

  // create a synthetic event (used by seed + simulation)
  function createEvent({src,dst,ttl,reason=''}) {
    const ts = new Date().toISOString();
    const id = nextId++;
    const flagged = !!reason;
    const ev = {id, ts, src, dst, ttl, flagged: flagged ? 1 : 0, reason};
    events.unshift(ev); // newest first
    feed.unshift(`${ts} — ${src} → ${dst} (ttl ${ttl})${flagged? ' [FLAGGED]':''}`);
    if (feed.length>50) feed.pop();
    if (events.length>1000) events.pop();
    if (flagged) showToast(`FLAGGED: ${src} ttl=${ttl}`);
    renderAll();
    return ev;
  }

  // detection heuristic (very simple frontend version using threshold + baseline)
  const baseline = {}; // src -> array of ttl
  function detect(src, ttl) {
    const windowSize = Number(windowInput.value) || 20;
    const threshold = Number(thresholdInput.value) || 10;
    if (!baseline[src]) baseline[src] = [];
    const arr = baseline[src];
    if (arr.length >= 5) {
      const median = arr.slice(-windowSize).sort((a,b)=>a-b)[Math.floor(Math.min(arr.length,windowSize)/2)];
      if (Math.abs(ttl - median) > threshold) {
        arr.push(ttl);
        return `TTL deviation (median ${median})`;
      }
    }
    // push and keep window
    arr.push(ttl);
    if (arr.length > windowSize) arr.shift();
    // new IP heuristic
    if (arr.length < 3 && (ttl < 5 || ttl > 240)) {
      return `Unusual TTL ${ttl}`;
    }
    return '';
  }

  // simulation engine: randomly generate legit/spoofed events
  function startSimulation(){
    simulateInterval = setInterval(()=>{
      // pick random srcs
      const legit = Math.random() > 0.35; // 65% legit
      const src = legit ? `10.0.2.${rand(2,50)}` : `${rand(1,223)}.${rand(0,255)}.${rand(0,255)}.${rand(1,254)}`;
      const dst = '192.168.56.101';
      // ttl: legit near 64 or 128; spoof random or extreme
      const ttl = legit ? (Math.random()>0.5? 64 + rand(-4,3) : 128 + rand(-6,6)) : rand(1,255);
      const reason = detect(src, ttl);
      createEvent({src,dst,ttl,reason});
    }, 900);
  }

  // utility random
  function rand(a,b){ return Math.floor(Math.random()*(b-a+1))+a; }

  // seed with a handful of sample events
  function seedSample(){
    const sample = [
      {src:'10.0.2.5',dst:'192.168.56.101',ttl:64},
      {src:'10.0.2.7',dst:'192.168.56.101',ttl:63},
      {src:'198.51.100.22',dst:'192.168.56.101',ttl:2,reason:'Unusual TTL 2'},
      {src:'203.0.113.50',dst:'192.168.56.101',ttl:128},
      {src:'172.16.5.9',dst:'192.168.56.101',ttl:43,reason:'TTL deviation (baseline)'},
    ];
    sample.forEach(s=> {
      const r = s.reason || detect(s.src, s.ttl);
      createEvent({...s, reason:r});
    });
  }

  // render logs table
  function renderLogs(){
    const q = searchInput.value.trim().toLowerCase();
    const ttlFilter = Number(document.getElementById('ttl-filter')?.value || 0) || null;
    logsBody.innerHTML = '';
    const rows = events.filter(e => {
      if (q){
        if (!(e.src.includes(q) || e.dst.includes(q) || String(e.ttl).includes(q))) return false;
      }
      if (ttlFilter && e.ttl >= ttlFilter) return false;
      return true;
    });
    rows.forEach(e => {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td>${e.id}</td><td>${e.ts}</td><td>${e.src}</td><td>${e.dst}</td><td>${e.ttl}</td><td>${e.flagged ? '<strong style="color:#ff8b8b">YES</strong>' : 'NO'}</td>`;
      tr.addEventListener('click', ()=> openDetail(e));
      logsBody.appendChild(tr);
    });
    totalCountEl.textContent = events.length;
    flagCountEl.textContent = events.filter(x=>x.flagged).length;
  }

  // render feed
  function renderFeed(){
    feedList.innerHTML = '';
    feed.slice(0,20).forEach(f=>{
      const li = document.createElement('li'); li.textContent = f; feedList.appendChild(li);
    });
  }

  // recent flags
  function renderRecentFlags(){
    recentFlags.innerHTML = '';
    events.filter(e=>e.flagged).slice(0,8).forEach(e=>{
      const tr = document.createElement('tr');
      tr.innerHTML = `<td>${e.ts}</td><td>${e.src}</td><td>${e.ttl}</td><td>${e.reason}</td>`;
      recentFlags.appendChild(tr);
    });
  }

  // stats
  function renderStats(){
    hpState.textContent = simulateInterval ? 'Active' : 'Inactive';
  }

  // open detail drawer
  function openDetail(ev){
    const drawer = document.getElementById('detail-drawer');
    const content = document.getElementById('detail-content');
    content.innerHTML = `<h3>Event #${ev.id}</h3>
      <p><b>Time:</b> ${ev.ts}</p>
      <p><b>Src:</b> ${ev.src}</p>
      <p><b>Dst:</b> ${ev.dst}</p>
      <p><b>TTL:</b> ${ev.ttl}</p>
      <p><b>Flagged:</b> ${ev.flagged ? 'Yes' : 'No'}</p>
      <p><b>Reason:</b> ${ev.reason || '-'}</p>`;
    drawer.classList.remove('hidden');
  }

  document.getElementById('close-drawer').addEventListener('click', ()=>{
    document.getElementById('detail-drawer').classList.add('hidden');
  });

  // toast
  const toast = document.getElementById('toast');
  let toastTimer = null;
  function showToast(txt, ms=2600){
    toast.textContent = txt;
    toast.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(()=> toast.classList.add('hidden'), ms);
  }

  // csv export
  function exportCSV(){
    if (events.length===0){ showToast('No data to export'); return; }
    const headers = ['id','ts','src','dst','ttl','flagged','reason'];
    const rows = events.map(e => [e.id,e.ts,e.src,e.dst,e.ttl,e.flagged,e.reason || ''].map(csvSafe).join(','));
    const csv = [headers.join(',')].concat(rows).join('\n');
    const blob = new Blob([csv], {type:'text/csv'});
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'honeypot_events.csv'; a.click();
    showToast('CSV exported');
  }
  function csvSafe(s){
    if (s==null) return '';
    return `"${String(s).replace(/"/g,'""')}"`;
  }

  // chart update
  function updateChart(){
    const counts = new Array(binLabels.length).fill(0);
    events.forEach(e=>{
      const t = e.ttl;
      let b = 0;
      if (t <= 15) b=0;
      else if (t<=31) b=1;
      else if (t<=47) b=2;
      else if (t<=63) b=3;
      else if (t<=79) b=4;
      else if (t<=95) b=5;
      else if (t<=127) b=6;
      else if (t<=191) b=7;
      else b=8;
      counts[b] += 1;
    });
    chart.data.datasets[0].data = counts;
    chart.update();
  }

  // open on load
  renderAll();

});

document.getElementById("logout-btn")?.addEventListener("click", async () => {
  if (!confirm("Are you sure you want to log out?")) return;
  try {
    const res = await fetch("/api/logout", { method: "POST" });
    if (res.ok) {
      // Clear local UI data if any
      localStorage.clear();
      sessionStorage.clear();
      window.location.href = "/login";
    } else {
      alert("Logout failed. Try again.");
    }
  } catch (err) {
    console.error("Logout error:", err);
    alert("Network error during logout.");
  }
});

