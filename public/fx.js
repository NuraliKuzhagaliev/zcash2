/**
 * Motion layer for the Overrule UI. Plain browser APIs only: no build step, no third-party code,
 * so the strict CSP (`script-src 'self'`) stays intact. Every effect respects `prefers-reduced-motion`.
 */
const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const GLYPHS = 'ABCDEFGHKLMNPRSTUVXYZ0123456789#/%*';

const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

/** Splits a heading into words that rise in one after another. */
export function splitWords(el) {
  const words = (el.textContent || '').trim().split(/\s+/);
  el.replaceChildren();
  words.forEach((word, i) => {
    const outer = document.createElement('span');
    outer.className = 'w';
    const inner = document.createElement('span');
    inner.textContent = word;
    inner.style.setProperty('--i', String(i));
    outer.append(inner);
    el.append(outer, ' ');
  });
}

/** Resolves random glyphs into `finalText`, left to right. */
export function scrambleTo(el, finalText, { delay = 0, duration = 650 } = {}) {
  if (reduced.matches) {
    el.textContent = finalText;
    return;
  }
  const startAt = performance.now() + delay;
  const frame = (now) => {
    if (!el.isConnected) return;
    const p = clamp((now - startAt) / duration, 0, 1);
    const settled = Math.floor(p * finalText.length);
    let out = finalText.slice(0, settled);
    for (let i = settled; i < finalText.length; i += 1) {
      const ch = finalText[i];
      out += /[\s@.,:+-]/.test(ch) ? ch : GLYPHS[Math.floor(Math.random() * GLYPHS.length)];
    }
    el.textContent = out;
    if (p < 1) requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}

/** Counts the first number in `text` up from zero, keeping its prefix, suffix and precision. */
export function tickTo(el, text) {
  const match = /-?\d+(?:\.\d+)?/.exec(text);
  if (reduced.matches || !match || el.dataset.ticked === text) {
    el.textContent = text;
    return;
  }
  el.dataset.ticked = text;
  const target = Number(match[0]);
  const decimals = (match[0].split('.')[1] || '').length;
  const before = text.slice(0, match.index);
  const after = text.slice(match.index + match[0].length);
  const startAt = performance.now();
  const frame = (now) => {
    if (el.dataset.ticked !== text) return;
    const p = clamp((now - startAt) / 900, 0, 1);
    const eased = 1 - (1 - p) ** 4;
    el.textContent = p < 1 ? `${before}${(target * eased).toFixed(decimals)}${after}` : text;
    if (p < 1) requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}

/** Slides the highlight of a segmented control under its active button. */
export function moveIndicator(group) {
  const active = group?.querySelector('.active');
  if (!active) return;
  group.style.setProperty('--ind-x', `${active.offsetLeft}px`);
  group.style.setProperty('--ind-y', `${active.offsetTop}px`);
  group.style.setProperty('--ind-w', `${active.offsetWidth}px`);
  group.style.setProperty('--ind-h', `${active.offsetHeight}px`);
}

/**
 * Fills the hero paper. Markup: `[[PERSON_1|Daniyar Akhmetov]]`.
 * Two identical layers are stacked: the masked one below, the original one above and clipped.
 */
export function renderHeroDoc(markup) {
  const build = (root, pick, className) => {
    root.replaceChildren();
    for (const line of markup.split('\n')) {
      const row = document.createElement('p');
      const parts = line.split(/\[\[([A-Z]+_\d+)\|([^\]]+)\]\]/);
      for (let i = 0; i < parts.length; i += 3) {
        if (parts[i]) row.append(parts[i]);
        if (parts[i + 1] === undefined) continue;
        const span = document.createElement('span');
        span.className = className;
        span.textContent = pick(parts[i + 1], parts[i + 2]);
        row.append(span);
      }
      root.append(row);
    }
  };
  const masked = document.getElementById('paper-masked');
  const raw = document.getElementById('paper-raw');
  if (!masked || !raw) return;
  build(masked, (token) => `{{${token}}}`, 'paper-token');
  build(raw, (_token, value) => value, 'paper-real');
}

function initHeroPaper() {
  const paper = document.getElementById('hero-paper');
  const stage = document.getElementById('hero-stage');
  const masked = document.getElementById('paper-masked');
  if (!paper || !stage || !masked) return;
  let scanTimer = 0;
  let held = false;
  let line = -1;

  const revealRow = (row) => {
    if (row) paper.style.setProperty('--band', `${row.offsetTop + row.offsetHeight / 2 - 4}px`);
  };
  const secretRows = () => [...masked.children].filter((row) => row.querySelector('.paper-token'));
  const nextRow = () => {
    const rows = secretRows();
    if (held || !rows.length || !masked.offsetHeight) return; // a hidden tab has no row positions
    line = (line + 1) % rows.length;
    revealRow(rows[line]);
  };

  const scan = () => {
    clearTimeout(scanTimer);
    line = -1;
    nextRow();
    paper.classList.remove('scanned', 'scanning');
    void paper.offsetWidth; // restart the CSS animation
    if (reduced.matches) {
      paper.classList.add('scanned');
      return;
    }
    paper.classList.add('scanning');
    scanTimer = setTimeout(() => {
      paper.classList.remove('scanning');
      paper.classList.add('scanned');
    }, 3400);
  };

  stage.addEventListener('pointermove', (e) => {
    const r = paper.getBoundingClientRect();
    const x = (e.clientX - r.left) / r.width;
    const y = (e.clientY - r.top) / r.height;
    held = true;
    const at = clamp(y, 0, 1) * paper.offsetHeight;
    const rows = [...masked.children];
    revealRow(rows.findLast((row) => row.offsetTop <= at) || rows[0]);
    if (e.pointerType === 'mouse' && !reduced.matches) {
      paper.style.setProperty('--ry', `${clamp(x - 0.5, -0.6, 0.6) * 9}deg`);
      paper.style.setProperty('--rx', `${clamp(0.5 - y, -0.6, 0.6) * 7}deg`);
    }
  });
  stage.addEventListener('pointerleave', () => {
    held = false;
    paper.style.removeProperty('--rx');
    paper.style.removeProperty('--ry');
  });
  document.getElementById('btn-rescan')?.addEventListener('click', scan);
  if (!reduced.matches) {
    setInterval(() => {
      if (!document.hidden && paper.classList.contains('scanned')) nextRow();
    }, 1900);
  }
  scan();
}

const VERTEX = 'attribute vec2 p;void main(){gl_Position=vec4(p,0.,1.);}';
const FRAGMENT = `precision mediump float;
uniform vec2 r;uniform float t;uniform vec2 m;
float h(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453);}
float n(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);
return mix(mix(h(i),h(i+vec2(1,0)),f.x),mix(h(i+vec2(0,1)),h(i+vec2(1,1)),f.x),f.y);}
float fbm(vec2 p){float v=0.,a=.5;for(int i=0;i<4;i++){v+=a*n(p);p=p*2.03+7.1;a*=.5;}return v;}
void main(){
vec2 u=gl_FragCoord.xy/r;vec2 q=vec2(u.x*r.x/r.y,u.y);vec2 mm=vec2(m.x*r.x/r.y,m.y);
float w=fbm(q*1.7+vec2(t*.04,-t*.03));
float s=fbm(q*2.4+w*1.9+vec2(-t*.03,t*.05));
float glow=exp(-2.6*distance(q,mm));
float ridge=smoothstep(.38,.5,s)*(1.-smoothstep(.5,.66,s));
vec3 c=vec3(.051,.047,.039);
c+=vec3(.957,.718,.157)*ridge*(.02+.20*glow);
c+=vec3(.5,.33,.1)*pow(s,3.)*(.22+1.1*glow);
c+=(h(gl_FragCoord.xy+fract(t))-.5)*.022;
float fade=smoothstep(0.,.35,u.y);
gl_FragColor=vec4(mix(vec3(.051,.047,.039),c,fade),1.);}`;

function initHeroShader() {
  const canvas = document.getElementById('hero-canvas');
  const gl = canvas?.getContext('webgl', { antialias: false, powerPreference: 'low-power' });
  if (!canvas || !gl) return; // the CSS gradient behind the canvas stays visible

  const program = gl.createProgram();
  for (const [type, source] of [[gl.VERTEX_SHADER, VERTEX], [gl.FRAGMENT_SHADER, FRAGMENT]]) {
    const shader = gl.createShader(type);
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    gl.attachShader(program, shader);
  }
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    canvas.remove();
    return;
  }
  gl.useProgram(program);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  const position = gl.getAttribLocation(program, 'p');
  gl.enableVertexAttribArray(position);
  gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);
  const uniforms = { r: gl.getUniformLocation(program, 'r'), t: gl.getUniformLocation(program, 't'), m: gl.getUniformLocation(program, 'm') };

  const target = { x: 0.72, y: 0.6 };
  const pos = { ...target };
  let visible = true;
  let raf = 0;

  const draw = (now) => {
    raf = 0;
    pos.x += (target.x - pos.x) * 0.04;
    pos.y += (target.y - pos.y) * 0.04;
    gl.uniform2f(uniforms.r, canvas.width, canvas.height);
    gl.uniform1f(uniforms.t, now / 1000);
    gl.uniform2f(uniforms.m, pos.x, pos.y);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    schedule();
  };
  const schedule = () => {
    if (!raf && visible && !document.hidden && !reduced.matches) raf = requestAnimationFrame(draw);
  };
  const resize = () => {
    // Smoke has no fine detail: half resolution keeps weak GPUs at 60 fps.
    canvas.width = Math.max(1, Math.round(canvas.clientWidth * 0.5));
    canvas.height = Math.max(1, Math.round(canvas.clientHeight * 0.5));
    gl.viewport(0, 0, canvas.width, canvas.height);
    if (!raf) raf = requestAnimationFrame(draw);
  };

  new ResizeObserver(resize).observe(canvas);
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    schedule();
  }).observe(canvas);
  document.addEventListener('visibilitychange', schedule);
  canvas.parentElement.addEventListener('pointermove', (e) => {
    const r = canvas.getBoundingClientRect();
    target.x = (e.clientX - r.left) / r.width;
    target.y = 1 - (e.clientY - r.top) / r.height;
  });
}

function initReveals() {
  const io = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entry.target.classList.add('in');
        io.unobserve(entry.target);
      }
    },
    { rootMargin: '0px 0px -8% 0px', threshold: 0.08 },
  );
  document.querySelectorAll('[data-reveal]').forEach((el) => io.observe(el));
}

function initSpotlight() {
  document.addEventListener(
    'pointermove',
    (e) => {
      const card = e.target instanceof Element ? e.target.closest('.card, .preset-card, .kpi-card, .flow-node') : null;
      if (!card) return;
      const r = card.getBoundingClientRect();
      card.style.setProperty('--mx', `${e.clientX - r.left}px`);
      card.style.setProperty('--my', `${e.clientY - r.top}px`);
    },
    { passive: true },
  );
}

export function initFx() {
  document.documentElement.classList.add('fx');
  initReveals();
  initSpotlight();
  initHeroPaper();
  initHeroShader();
  const groups = document.querySelectorAll('.tabs, .lang-switch');
  const realign = () => groups.forEach(moveIndicator);
  new ResizeObserver(realign).observe(document.body);
  document.fonts?.ready.then(realign);
}
