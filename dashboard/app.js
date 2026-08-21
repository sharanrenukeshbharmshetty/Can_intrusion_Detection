// Mock data and UI interactions for CyberTruck IDS dashboard
(function(){
  const tempArc = document.getElementById('tempArc');
  const tempValue = document.getElementById('tempValue');
  const accelCanvas = document.getElementById('accelCanvas');
  const accelValue = document.getElementById('accelValue');
  const threatPct = document.getElementById('threatPct');
  const factTemp = document.getElementById('factTemp');
  const factAccel = document.getElementById('factAccel');
  const intrusionOverlay = document.getElementById('intrusionOverlay');
  const eyeVideo = document.getElementById('eyeVideo');
  const predictBtn = document.getElementById('predictBtn');
  const logList = document.getElementById('logList');
  const ackAllBtn = document.getElementById('ackAll');
  const viewHistoryBtn = document.getElementById('viewHistory');
  const autopredictBtn = document.getElementById('autopredict');
  const randomBtn = document.getElementById('randomize');

  let auto = false;
  let last = {temp:45,accel:0.6};
  let seq = [];
  let seqPlaying = false;
  const seqPos = document.getElementById('seqPos');
  const seqLabel = document.getElementById('seqLabel');
  const playSeqBtn = document.getElementById('playSeq');

  function setTemp(t){
    last.temp = t;
    tempValue.textContent = t.toFixed(1)+" °C";
    factTemp.textContent = t.toFixed(1)+" °C";
    // map t (0..120) to dashoffset (502 -> 0)
    const pct = Math.max(0,Math.min(1,(t/120)));
    const dash = 502 - (502 * pct);
    tempArc.style.strokeDashoffset = dash;
  }

  // Accel gauge: draw a speedometer-like arc, needle
  const ctx = accelCanvas.getContext('2d');
  function drawAccel(a){
    const w = accelCanvas.width, h = accelCanvas.height;
    ctx.clearRect(0,0,w,h);
    // draw red threshold zone (for visual reference) -- >3.0 m/s² considered high
    const thresh = 3.0; const max = 4;
    const start = Math.PI + Math.PI * (thresh / max);
    ctx.beginPath(); ctx.lineWidth = 18; ctx.strokeStyle = 'rgba(255,59,59,0.12)'; ctx.arc(w/2,h,120,start,Math.PI*2,false); ctx.stroke();
    // background arc
    ctx.lineWidth = 10;ctx.strokeStyle = '#071427';ctx.beginPath();ctx.arc(w/2,h,120,Math.PI,Math.PI*2,false);ctx.stroke();
    // colored arc
    const pct = Math.max(0,Math.min(1,(a/4))); // assume 4 m/s² max
    const grd = ctx.createLinearGradient(0,0,w,0);
    grd.addColorStop(0,'#00ffd5');grd.addColorStop(0.6,'#ffd500');grd.addColorStop(1,'#ff3b3b');
    ctx.strokeStyle = grd;ctx.beginPath();ctx.arc(w/2,h,120,Math.PI,Math.PI + Math.PI * pct,false);ctx.stroke();
    // needle
    const angle = Math.PI + Math.PI * pct;
    const nx = w/2 + Math.cos(angle) * 90;
    const ny = h + Math.sin(angle) * 90;
    ctx.lineWidth = 3;ctx.strokeStyle = '#ffffff';ctx.beginPath();ctx.moveTo(w/2,h);ctx.lineTo(nx,ny);ctx.stroke();
    accelValue.textContent = a.toFixed(2) + ' m/s²';
    factAccel.textContent = a.toFixed(2) + ' m/s²';
  }

  // persistence: save and load logs from localStorage
  const STORAGE_KEY = 'cybertruck_event_log_v1';
  function saveLogs(){
    const items = Array.from(logList.children).map(li=>li.textContent);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(items));
  }
  function loadLogs(){
    const raw = localStorage.getItem(STORAGE_KEY);
    if(!raw) return;
    try{
      const items = JSON.parse(raw);
      logList.innerHTML='';
      for(const t of items.slice(0,200)){
        const li = document.createElement('li'); li.textContent = t; logList.appendChild(li);
      }
    }catch(e){console.warn('failed to load logs',e)}
  }

  // Mock predictor: logistic on weighted sum of normalized temp and accel
  function predict(t,a){
    // normalize
    const nt = Math.max(0,Math.min(1,t/120));
    const na = Math.max(0,Math.min(1,a/4));
    // weights found by hand for demo
    const z = -4 + 6*nt + 6*na + (Math.random()-0.5)*0.6;
    const p = 1/(1+Math.exp(-z));
    return p;
  }

  function updatePrediction(){
    const p = predict(last.temp,last.accel);
    const pct = Math.round(p*100);
    // smooth animate percent to new value
    animatePercent(parseInt(threatPct.textContent) || 0, pct, 700, (v)=>{ threatPct.textContent = v + '%';});

    // overlay state
    intrusionOverlay.classList.remove('safe','medium','high');
    if(p<0.33) intrusionOverlay.classList.add('safe');
    else if(p<0.66) intrusionOverlay.classList.add('medium');
    else intrusionOverlay.classList.add('high');

    // visual dramatization: pause eye video on high threat to draw attention
    try{
      if(eyeVideo){ if(p>=0.66) eyeVideo.pause(); else { if(eyeVideo.paused) eyeVideo.play(); } }
    }catch(e){ /* ignore */ }

  // append log
  // remove placeholder if present
  if(logList.children.length===1 && logList.children[0].classList.contains('muted')) logList.innerHTML = '';
  const li = document.createElement('li');
    const time = new Date().toLocaleTimeString();
    li.textContent = `${time} — Prediction ${pct}% (T:${last.temp.toFixed(1)}°C A:${last.accel.toFixed(2)}m/s²)`;
    logList.prepend(li);
    if(logList.children.length>20) logList.removeChild(logList.lastChild);
    saveLogs();
  }

  predictBtn.addEventListener('click',()=>{
    updatePrediction();
  });

  // events quick actions
  if(ackAllBtn) ackAllBtn.addEventListener('click',()=>{ logList.innerHTML = '<li class="muted small">All events acknowledged</li>'; });
  if(viewHistoryBtn) viewHistoryBtn.addEventListener('click',()=>{ alert('Full event history viewer is not implemented yet.'); });

  // history modal wiring
  const historyModal = document.getElementById('historyModal');
  const historyBackdrop = document.getElementById('historyBackdrop');
  const historyList = document.getElementById('historyList');
  const closeHistory = document.getElementById('closeHistory');
  function openHistory(){
    // populate
    historyList.innerHTML='';
    const items = Array.from(logList.children).map(li=>li.textContent);
    if(items.length===0) historyList.innerHTML = '<li class="muted small">No history available</li>';
    else for(const it of items) { const li=document.createElement('li'); li.textContent=it; historyList.appendChild(li); }
    historyModal.classList.remove('hidden'); historyModal.setAttribute('aria-hidden','false');
  }
  function closeHistoryModal(){ historyModal.classList.add('hidden'); historyModal.setAttribute('aria-hidden','true'); }
  if(viewHistoryBtn) viewHistoryBtn.addEventListener('click', openHistory);
  if(closeHistory) closeHistory.addEventListener('click', closeHistoryModal);
  if(historyBackdrop) historyBackdrop.addEventListener('click', closeHistoryModal);

  // persist existing logs on load
  loadLogs();

  autopredictBtn.addEventListener('click',()=>{
    auto = !auto;autopredictBtn.textContent = 'Auto Predict: ' + (auto? 'ON':'OFF');
    autopredictBtn.classList.toggle('neon',auto);
  });

  randomBtn.addEventListener('click',()=>{
    const t = 30 + Math.random()*70;
    const a = Math.random()*3.5;
    setTemp(t);last.accel = a;drawAccel(a);
  });

  // sequence controls
  function buildSampleSequence(){
    seq = [];
    for(let i=0;i<12;i++) seq.push({t:30 + i*6 + Math.random()*6, a: Math.abs(Math.sin(i/3))*3.2 * Math.random()});
    seqPos.max = seq.length-1; seqPos.value = 0; seqLabel.textContent = `Sequence: 0 / ${seq.length-1}`;
  }

  seqPos.addEventListener('input',(e)=>{
    const idx = Number(e.target.value);
    seqLabel.textContent = `Sequence: ${idx} / ${seq.length-1}`;
    if(seq[idx]){ setTemp(seq[idx].t); last.accel = seq[idx].a; drawAccel(last.accel); updatePrediction(); }
  });

  playSeqBtn.addEventListener('click',()=>{
    if(seqPlaying){ seqPlaying=false; playSeqBtn.textContent='Play Sequence'; return; }
    seqPlaying=true; playSeqBtn.textContent='Stop Sequence';
    let i=0; const iv = setInterval(()=>{
      if(!seqPlaying || i>=seq.length){ seqPlaying=false; playSeqBtn.textContent='Play Sequence'; clearInterval(iv); return; }
      seqPos.value = i; seqPos.dispatchEvent(new Event('input'));
      i++;
    },900);
  });

  buildSampleSequence();

  // small loop for auto changing values (simulated sensors)
  setInterval(()=>{
    // gentle drift
    last.temp += (Math.random()-0.5)*1.2;
    last.temp = Math.max(5,Math.min(120,last.temp));
    last.accel += (Math.random()-0.5)*0.2;
    last.accel = Math.max(0,Math.min(4,last.accel));
    setTemp(last.temp);drawAccel(last.accel);
    if(auto){updatePrediction();}
  },1200);

  // init
  setTemp(last.temp);drawAccel(last.accel);
  threatPct.textContent = '--%';factTemp.textContent='-- °C';factAccel.textContent='-- m/s²';
  // background animation
  initBg();

  // allow click-to-toggle for the cyber eye video
  const predVis = document.getElementById('predictionVisual');
  if(predVis && eyeVideo){ predVis.addEventListener('click', ()=>{ if(eyeVideo.paused) eyeVideo.play(); else eyeVideo.pause(); }); }

  // show a helpful notice if the video resource is missing or fails to load
  const eyeVideoNotice = document.getElementById('eyeVideoNotice');
  if(eyeVideo){
    // fired if the video cannot be loaded
    eyeVideo.addEventListener('error', ()=>{
      console.warn('eyeVideo failed to load');
      if(eyeVideoNotice) eyeVideoNotice.classList.remove('hidden');
    });
    // if metadata loads, hide any notice
    eyeVideo.addEventListener('loadedmetadata', ()=>{ if(eyeVideoNotice) eyeVideoNotice.classList.add('hidden'); });
    // also attempt a quick ready check
    setTimeout(()=>{ if(eyeVideo.readyState < 2 && eyeVideoNotice) eyeVideoNotice.classList.remove('hidden'); }, 500);
  } else {
    if(eyeVideoNotice) eyeVideoNotice.classList.remove('hidden');
  }

  // helper: animate integer percent
  function animatePercent(from,to,duration,cb){
    const start = performance.now();
    requestAnimationFrame(function tick(now){
      const t = Math.min(1,(now-start)/duration);
      const v = Math.round(from + (to-from)* (t<0?0:(t)));
      cb(v);
      if(t<1) requestAnimationFrame(tick);
    });
  }

  // background canvas: subtle moving nodes
  function initBg(){
    const c = document.getElementById('bgCanvas');
    const dpr = window.devicePixelRatio || 1; function resize(){ c.width = innerWidth * dpr; c.height = innerHeight * dpr; c.style.width = innerWidth+'px'; c.style.height = innerHeight+'px'; }
    resize(); window.addEventListener('resize',resize);
    const ctx = c.getContext('2d');
    const nodes = Array.from({length:28},()=>({x:Math.random()*c.width,y:Math.random()*c.height, vx:(Math.random()-0.5)*0.6, vy:(Math.random()-0.5)*0.6, r:6+Math.random()*18}))
    function frame(){ ctx.clearRect(0,0,c.width,c.height); ctx.globalCompositeOperation='lighter';
      for(let n of nodes){ n.x+=n.vx; n.y+=n.vy; if(n.x<0||n.x>c.width) n.vx*=-1; if(n.y<0||n.y>c.height) n.vy*=-1; const g=ctx.createRadialGradient(n.x,n.y,0,n.x,n.y,n.r*2); g.addColorStop(0,'rgba(124,60,255,0.08)'); g.addColorStop(1,'rgba(124,60,255,0)'); ctx.fillStyle=g; ctx.beginPath(); ctx.arc(n.x,n.y,n.r,0,Math.PI*2); ctx.fill(); }
      requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }
})();
