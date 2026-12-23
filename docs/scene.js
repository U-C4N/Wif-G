/* The way from a PC to the web, one part of which can be broken.
   Everything on screen is a function of time, so the README picture is rendered from the same code:
   index.html?still&theme=dark exposes drawAt(seconds). */
(() => {
'use strict';
const T = window.THREE;
const query = new URLSearchParams(location.search);
const still = query.has('still');
const stage = document.getElementById('stage');
const verdict = document.getElementById('verdict');
document.documentElement.classList.toggle('still', still);

// ---- What Wif-G says; the texts come from src/network_analyzer/diagnostics.py ----
const HEALTHY = ['No network fault found', 'Every part between this PC and the web answers.'];
const PARTS = [
  { id: 'pc', name: 'PC', says: ['The fault is in this PC\u2019s connection',
    'Turn on Wi-Fi or plug in a cable. Check airplane mode.'] },
  { id: 'wifi', name: 'Wi-Fi', says: ['Weak Wi-Fi signal',
    'Move closer, place the router high and in the open, or add a mesh point.'] },
  { id: 'router', name: 'Router', says: ['The router has no internet access',
    'Power the router off for 30 seconds. If that fails, call your provider.'] },
  { id: 'line', name: 'Provider', says: ['Loss or delay on the internet line',
    'The router link is clean, so the line is at fault. If it stays, call your provider.'] },
  { id: 'dns', name: 'DNS', says: ['The fault is the DNS server',
    'Sites do not open by name. Apply a working DNS in the speed menu.'] },
  { id: 'web', name: 'Web', says: null },
];
const LOOP = 12;   // Seconds after which the README picture repeats.
const SCRIPT = [[2.2, 'wifi', true], [5.6, 'wifi', false], [7.6, 'dns', true], [11, 'dns', false]];
const FADE = 0.45;

// ---- Which part is broken when ----
const changes = Object.fromEntries(PARTS.map(p => [p.id, []]));   // id -> [time, broken], oldest first
if (still) for (const lap of [-1, 0, 1]) for (const [at, id, on] of SCRIPT) changes[id].push([at + lap * LOOP, on]);

function brokenAt(id, time) {
  let on = false;
  for (const [at, value] of changes[id]) { if (at > time) break; on = value; }
  return on;
}
/** 0 = healthy, 1 = broken, easing after each change. */
function damage(id, time) {
  let level = 0, last = -Infinity;
  for (const [at, value] of changes[id]) {
    if (at > time) break;
    level = value ? 1 : 0; last = at;
  }
  const x = Math.min(1, (time - last) / FADE), eased = x * x * (3 - 2 * x);
  return level ? eased : (last === -Infinity ? 0 : 1 - eased);
}

// ---- Theme ----
const THEMES = {
  dark: { body: 0xf2f6fc, shade: 0x9fb6dc, deep: 0x0a2350, packet: 0xffffff, ok: 0x7fe0a6, bad: 0xff7d74,
    dead: 0x5f7cab, shadow: 0.42, sky: 0xffffff, bounce: 0x3f6cb8, sun: 2.1, fill: 1.55 },
  light: { body: 0xffffff, shade: 0xa9bede, deep: 0x17305c, packet: 0x0c3478, ok: 0x1f9d57, bad: 0xd23b3b,
    dead: 0xb4c1d6, shadow: 0.2, sky: 0xffffff, bounce: 0xb9cdef, sun: 1.9, fill: 2.1 },
};
// The four wire pairs of a network cable.
const PAIRS = [0xf28a1e, 0x2fa65c, 0x3b8cf0, 0x9a6238];
const media = matchMedia('(prefers-color-scheme: dark)');
let theme;

// ---- Scene ----
const renderer = new T.WebGLRenderer({ antialias: true, alpha: true, preserveDrawingBuffer: still });
renderer.shadowMap.enabled = true;
renderer.shadowMap.type = T.PCFShadowMap;
renderer.domElement.setAttribute('aria-hidden', 'true');
stage.prepend(renderer.domElement);
const scene = new T.Scene();
const camera = new T.PerspectiveCamera(17, 1, 1, 200);
const hemisphere = new T.HemisphereLight();
const sun = new T.DirectionalLight(0xffffff);
sun.position.set(-7, 13, 9);
sun.castShadow = true;
sun.shadow.mapSize.set(4096, 2048);
sun.shadow.radius = 5;
Object.assign(sun.shadow.camera, { left: -12, right: 12, top: 7, bottom: -7, near: 1, far: 40 });
sun.shadow.bias = -0.0004;
sun.shadow.normalBias = 0.02;
scene.add(hemisphere, sun);

const material = (roughness = 0.62) => new T.MeshStandardMaterial({ roughness });
const M = { body: material(), shade: material(), deep: material(0.45) };
const add = (parent, geometry, mat, x = 0, y = 0, z = 0) => {
  const mesh = new T.Mesh(geometry, mat);
  mesh.position.set(x, y, z);
  mesh.castShadow = mesh.receiveShadow = true;
  parent.add(mesh);
  return mesh;
};
const box = (w, h, d, r = 0.06) => new T.RoundedBoxGeometry(w, h, d, 5, r);
const rod = (r, h, r2 = r) => new T.CylinderGeometry(r2, r, h, 28);

const floor = new T.Mesh(new T.PlaneGeometry(80, 40), new T.ShadowMaterial());
floor.rotation.x = -Math.PI / 2;
floor.receiveShadow = true;
scene.add(floor);

const SPOTS = { pc: [-7.3, 0.5], wifi: [-4.85, 0.3], router: [-2.5, 0], line: [0.95, -0.5], dns: [4.35, 0.1], web: [7.35, 0] };
const groups = {}, rims = {};
for (const [id, [x, z]] of Object.entries(SPOTS)) {
  const group = groups[id] = new T.Group();
  group.position.set(x, 0, z);
  scene.add(group);
  if (id === 'wifi') continue;   // Wi-Fi is the air between two parts, so it has no stand.
  add(group, rod(1.12, 0.12, 1.08), M.shade, 0, 0.06, 0);
  rims[id] = add(group, new T.TorusGeometry(1.1, 0.045, 12, 96), new T.MeshBasicMaterial(), 0, 0.12, 0);
  rims[id].rotation.x = Math.PI / 2;
  rims[id].castShadow = false;
}

// PC: a laptop whose screen lists the parts and their state.
const laptop = new T.Group();
laptop.position.y = 0.12;
laptop.rotation.y = 0.42;
groups.pc.add(laptop);
add(laptop, box(1.5, 0.09, 1.0, 0.04), M.body, 0, 0.05, 0.12);
add(laptop, box(1.28, 0.012, 0.42, 0.005), M.shade, 0, 0.099, 0.0);
add(laptop, box(0.42, 0.012, 0.24, 0.005), M.shade, 0, 0.099, 0.42);
const lid = new T.Group();
lid.position.set(0, 0.09, -0.36);
lid.rotation.x = -0.24;
laptop.add(lid);
add(lid, box(1.5, 1.0, 0.06, 0.03), M.body, 0, 0.5, 0);
const screen = document.createElement('canvas');
screen.width = 512; screen.height = 320;
const screenTexture = new T.CanvasTexture(screen);
screenTexture.colorSpace = T.SRGBColorSpace;
screenTexture.anisotropy = 8;
const glass = new T.Mesh(new T.PlaneGeometry(1.38, 0.86), new T.MeshBasicMaterial({ map: screenTexture }));
glass.position.set(0, 0.5, 0.032);
lid.add(glass);

// Wi-Fi: waves that leave the router towards the PC.
const waves = [0.55, 1.0, 1.45, 1.9].map(radius => {
  const wave = new T.Mesh(new T.TorusGeometry(radius, 0.055, 14, 48, 1.25),
    new T.MeshStandardMaterial({ roughness: 0.5, transparent: true }));
  wave.position.set(1.35, 0.72, 0);
  wave.rotation.z = Math.PI - 0.625;
  wave.castShadow = true;
  groups.wifi.add(wave);
  return wave;
});

// Router.
const router = new T.Group();
router.position.y = 0.12;
router.rotation.y = 0.12;
groups.router.add(router);
add(router, box(1.5, 0.32, 0.86, 0.1), M.body, 0, 0.18, 0);
for (const side of [-1, 1]) {
  const antenna = add(router, rod(0.05, 1.05, 0.035), M.deep, side * 0.56, 0.82, -0.32);
  antenna.rotation.z = -side * 0.14;
}
const lamps = [-0.45, -0.27, -0.09, 0.09].map(x => {
  const lamp = add(router, new T.SphereGeometry(0.042, 16, 12), new T.MeshBasicMaterial(), x, 0.2, 0.43);
  lamp.castShadow = false;
  return lamp;
});

// Provider: a telephone pole.
const pole = new T.Group();
pole.position.y = 0.1;
groups.line.add(pole);
add(pole, rod(0.1, 3.3, 0.075), M.body, 0, 1.65, 0);
add(pole, box(1.35, 0.12, 0.12, 0.03), M.body, 0, 2.85, 0);
add(pole, box(0.42, 0.62, 0.3, 0.05), M.shade, 0, 1.55, 0.2);
for (const x of [-0.55, -0.28, 0.28, 0.55]) add(pole, rod(0.055, 0.16, 0.04), M.deep, x, 2.98, 0);

// DNS: a signpost, because it turns a name into directions.
const post = new T.Group();
post.position.y = 0.1;
groups.dns.add(post);
add(post, rod(0.075, 2.05, 0.06), M.body, 0, 1.02, 0);
const arrow = new T.Shape();
arrow.moveTo(-0.55, -0.15); arrow.lineTo(0.4, -0.15); arrow.lineTo(0.62, 0); arrow.lineTo(0.4, 0.15); arrow.lineTo(-0.55, 0.15);
const arrowGeometry = new T.ExtrudeGeometry(arrow, { depth: 0.07, bevelSize: 0.015, bevelThickness: 0.015, bevelSegments: 3 });
arrowGeometry.translate(0.1, 0, 0.06);
const signs = [[1.68, 0.1, M.body], [1.3, 2.75, M.shade], [0.92, -0.5, M.body]].map(([y, angle, mat]) => {
  const sign = add(post, arrowGeometry, mat, 0, y, 0);
  sign.userData.angle = angle;
  return sign;
});

// Web: a globe.
const globe = new T.Group();
globe.position.y = 1.12;
globe.rotation.z = -0.3;
groups.web.add(globe);
add(groups.web, rod(0.3, 0.2, 0.14), M.body, 0, 0.2, 0);
add(globe, new T.SphereGeometry(0.8, 64, 40), M.body);
const spin = new T.Group();
globe.add(spin);
for (let i = 0; i < 4; i++) add(spin, new T.TorusGeometry(0.806, 0.014, 8, 96), M.deep).rotation.y = i * Math.PI / 4;
for (const latitude of [-0.7, 0, 0.7]) {
  add(spin, new T.TorusGeometry(0.806 * Math.cos(latitude), 0.014, 8, 96), M.deep, 0, 0.806 * Math.sin(latitude), 0).rotation.x = Math.PI / 2;
}

// ---- The cable: four twisted pairs from the router to the web ----
const v = (x, y, z) => new T.Vector3(x, y, z);
const cable = new T.CatmullRomCurve3([
  v(-2.05, 0.34, -0.38), v(-1.45, 0.3, -0.62), v(-0.55, 1.1, -0.62), v(0.95, 3.1, -0.5),
  v(2.7, 1.95, -0.3), v(4.35, 2.2, 0.1), v(5.6, 1.35, 0.06), v(6.75, 1.25, 0)], false, 'centripetal');
class Strand extends T.Curve {
  constructor(phase) { super(); this.phase = phase; }
  getPoint(u, target = new T.Vector3()) {
    const angle = this.phase + u * cable.getLength() * 5.2, tangent = cable.getTangentAt(u);
    const side = v(0, 0, 1).cross(tangent).normalize(), up = tangent.clone().cross(side);
    return target.copy(cable.getPointAt(u)).addScaledVector(side, Math.cos(angle) * 0.062).addScaledVector(up, Math.sin(angle) * 0.062);
  }
}
PAIRS.forEach((color, i) => add(scene, new T.TubeGeometry(new Strand(i * Math.PI / 2), 700, 0.05, 8),
  new T.MeshStandardMaterial({ color, roughness: 0.45 })));

// ---- Packets ----
const hop = new T.CatmullRomCurve3([v(-7.2, 1.1, 0.45), v(-6.1, 1.62, 0.4), v(-4.85, 1.72, 0.3), v(-3.6, 1.35, 0.1), v(-2.5, 0.5, 0)]);
// On the cable the packets ride on top, where they can be seen.
const ride = cable.getSpacedPoints(400).map((p, i) => p.add(v(0, 0.2 * Math.min(1, i / 40), 0.06)));
const route = [...hop.getSpacedPoints(120), ...ride];
const reach = [0];
for (let i = 1; i < route.length; i++) reach.push(reach[i - 1] + route[i].distanceTo(route[i - 1]));
const LENGTH = reach.at(-1);
function onRoute(distance, target) {
  let low = 0, high = reach.length - 1;
  while (high - low > 1) { const middle = (low + high) >> 1; if (reach[middle] <= distance) low = middle; else high = middle; }
  return target.lerpVectors(route[low], route[high], Math.min(1, (distance - reach[low]) / (reach[high] - reach[low] || 1)));
}
const nearest = ([x, z], from = 0) => reach[route.reduce((best, p, i) =>
  i >= from && Math.abs(p.x - x) < Math.abs(route[best].x - x) ? i : best, from)];
const GATES = [['pc', 0.05], ['wifi', nearest(SPOTS.wifi)], ['router', nearest(SPOTS.router)],
  ['line', nearest(SPOTS.line, 121)], ['dns', nearest(SPOTS.dns, 121)]];
const SPEED = LENGTH / 3.4, EVERY = 0.4, FALL = 1.1, MAX = 64;
const packets = new T.InstancedMesh(box(0.34, 0.23, 0.23, 0.05), new T.MeshStandardMaterial({ roughness: 0.4 }), MAX);
packets.castShadow = true;
packets.frustumCulled = false;
packets.setColorAt(0, new T.Color());
scene.add(packets);
const at = v(), ahead = v(), pose = new T.Object3D(), tint = new T.Color();

function drawPackets(time) {
  let count = 0;
  const lifetime = LENGTH / SPEED + FALL;
  for (let k = Math.ceil((time - lifetime) / EVERY); k * EVERY <= time && count < MAX; k++) {
    const born = k * EVERY, travelled = (time - born) * SPEED;
    let stop = LENGTH, lost = false;
    for (const [id, gate] of GATES) if (brokenAt(id, born + gate / SPEED)) { stop = gate; lost = true; break; }
    if (travelled >= stop && !lost) continue;
    onRoute(Math.min(travelled, stop), at);
    onRoute(Math.min(Math.min(travelled, stop) + 0.05, LENGTH), ahead);
    pose.position.copy(at);
    pose.lookAt(ahead);
    pose.rotateY(Math.PI / 2);
    let size = Math.min(1, travelled / 0.4, lost ? 1 : (LENGTH - travelled) / 0.4);
    tint.set(theme.packet);
    if (lost && travelled >= stop) {
      // A lost packet turns red, drops to the floor and vanishes.
      const since = time - born - stop / SPEED, way = ((k * 7919) % 11) / 11 - 0.5;
      if (since > FALL) continue;
      const height = at.y - 0.1, landed = Math.min(since, Math.sqrt(height / 5.5));
      pose.position.y = at.y - 5.5 * landed * landed;
      pose.position.x += way * 1.3 * landed;
      pose.position.z += (0.5 + Math.abs(way)) * landed * 1.1;
      pose.rotation.x += since * way * 5 * (landed === since ? 1 : landed / since);
      size *= Math.min(1, (FALL - since) / 0.3);
      tint.set(theme.bad);
    }
    pose.scale.setScalar(Math.max(size, 0.001));
    pose.updateMatrix();
    packets.setMatrixAt(count, pose.matrix);
    packets.setColorAt(count++, tint);
  }
  packets.count = count;
  packets.instanceMatrix.needsUpdate = packets.instanceColor.needsUpdate = true;
}

// ---- Drawing one moment ----
const mix = (target, a, b, amount) => target.set(a).lerp(tint.set(b), amount);
const hex = number => '#' + number.toString(16).padStart(6, '0');
let screenKey = '';
function drawScreen(time) {
  const checked = PARTS.map(p => brokenAt(p.id, time)), off = checked[0];
  const key = checked.join() + theme.deep;
  if (key === screenKey) return;
  screenKey = key;
  const g = screen.getContext('2d');
  g.fillStyle = hex(theme.deep);
  g.fillRect(0, 0, 512, 320);
  let dead = off;
  PARTS.forEach((p, i) => {
    const y = 42 + i * 47;
    g.fillStyle = checked[i] ? hex(theme.bad) : hex(dead ? 0x5f7cab : 0x7fe0a6);
    g.beginPath(); g.arc(52, y, 13, 0, 7); g.fill();
    g.fillStyle = checked[i] ? hex(theme.bad) : dead ? '#5f7cab' : '#dbe7fb';
    g.beginPath(); g.roundRect(88, y - 9, [150, 210, 250, 300, 190, 230][i], 18, 9); g.fill();
    dead = dead || checked[i];
  });
  screenTexture.needsUpdate = true;
}

function firstFault(time) { return PARTS.find(p => p.says && brokenAt(p.id, time)); }

let shown;
function drawVerdict(time) {
  const fault = firstFault(time);
  if (fault === shown && shown !== undefined) return;
  shown = fault ?? null;
  const [title, advice] = fault ? fault.says : HEALTHY;
  verdict.dataset.state = fault ? 'bad' : 'ok';
  verdict.querySelector('h1').textContent = title;
  verdict.querySelector('p').textContent = advice;
}

function draw(time) {
  const level = Object.fromEntries(PARTS.map(p => [p.id, damage(p.id, time)]));
  const wobble = Math.sin(time * Math.PI * 4);
  for (const [id, rim] of Object.entries(rims)) mix(rim.material.color, theme.ok, theme.bad, level[id]);
  waves.forEach((wave, i) => {
    const beat = 0.5 + 0.5 * Math.cos((time * 1.5 - i * 0.22) * 2 * Math.PI);
    mix(wave.material.color, theme.ok, i ? theme.dead : theme.bad, level.wifi);
    wave.material.opacity = T.MathUtils.lerp(0.5 + 0.5 * beat, i ? 0.6 - i * 0.1 : 1, level.wifi);
    wave.scale.setScalar(1 + 0.02 * beat);
  });
  lamps.forEach((lamp, i) => {
    const blink = Math.sin((time * (1 + i % 2) + i * 0.3) * 2 * Math.PI) > -0.6;
    mix(lamp.material.color, blink ? theme.ok : theme.deep, i ? theme.deep : theme.bad, level.router);
  });
  pole.rotation.z = -0.16 * level.line;
  signs.forEach((sign, i) => {
    // Broken: the signs hang loose and swing.
    sign.rotation.y = sign.userData.angle * (1 - 0.5 * level.dns);
    sign.rotation.z = level.dns * ([-0.75, -0.5, 0.6][i] + 0.07 * wobble * (i % 2 ? -1 : 1));
  });
  spin.rotation.y = time * 2 * Math.PI / LOOP / 2;
  drawPackets(time);
  drawScreen(time);
  drawVerdict(time);
  renderer.render(scene, camera);
}

// ---- Labels: each one is the switch that breaks its part ----
const labels = PARTS.map(part => {
  const label = document.createElement(part.says && !still ? 'button' : 'span');
  label.className = 'part';
  label.textContent = part.name;
  if (part.says && !still) {
    label.type = 'button';
    label.setAttribute('aria-pressed', 'false');
    label.title = `Break: ${part.name}`;
    label.addEventListener('click', () => toggle(part, label));
  } else {
    label.style.cursor = 'default';
    label.style.textDecoration = 'none';
  }
  stage.append(label);
  return label;
});

function toggle(part, label) {
  const now = clock(), on = !brokenAt(part.id, now);
  changes[part.id].push([now, on]);
  label.setAttribute('aria-pressed', String(on));
  label.title = `${on ? 'Repair' : 'Break'}: ${part.name}`;
  if (calm.matches) draw(now + 2);
}

function layout() {
  const width = stage.clientWidth, height = stage.clientHeight, aspect = width / height;
  renderer.setPixelRatio(still ? Number(query.get('scale') || 1) : Math.min(devicePixelRatio, 2));
  renderer.setSize(width, height, false);
  camera.aspect = aspect;
  // Fit the whole row, whatever the shape of the window.
  const half = Math.tan(T.MathUtils.degToRad(camera.fov / 2));
  const distance = Math.max(9.15 / (half * aspect), 3.3 / half);
  const turn = 0.11, tilt = 0.31;
  const middle = v(0.05, aspect < 1.2 ? 1.2 : 1.95, 0);
  camera.position.set(Math.sin(turn) * Math.cos(tilt), Math.sin(tilt), Math.cos(turn) * Math.cos(tilt))
    .multiplyScalar(distance).add(middle);
  camera.lookAt(middle);
  camera.updateProjectionMatrix();
  camera.updateMatrixWorld();
  PARTS.forEach((part, i) => {
    const [x, z] = SPOTS[part.id], spot = v(x, 0, z + 1.35).project(camera);
    labels[i].style.transform = `translate(${(spot.x + 1) / 2 * width}px, ${(1 - spot.y) / 2 * height}px) translateX(-50%)`;
  });
}

function dress() {
  const name = query.get('theme') || (media.matches ? 'dark' : 'light');
  document.documentElement.dataset.theme = name;
  theme = THEMES[name];
  for (const key of ['body', 'shade', 'deep']) M[key].color.set(theme[key]);
  hemisphere.color.set(theme.sky);
  hemisphere.groundColor.set(theme.bounce);
  hemisphere.intensity = theme.fill;
  sun.intensity = theme.sun;
  floor.material.opacity = theme.shadow;
}

// ---- Running ----
const calm = matchMedia('(prefers-reduced-motion: reduce)');
const started = performance.now();
const clock = () => (performance.now() - started) / 1000;
dress();
layout();
if (still) {
  window.LOOP = LOOP;
  window.drawAt = time => { draw(time); return true; };
  draw(0);
} else {
  const redraw = () => { layout(); if (calm.matches) draw(clock()); };
  new ResizeObserver(redraw).observe(stage);
  media.addEventListener('change', () => { dress(); screenKey = ''; redraw(); });
  const frame = () => { if (!calm.matches) { draw(clock()); requestAnimationFrame(frame); } };
  calm.addEventListener('change', () => calm.matches ? draw(clock()) : frame());
  if (calm.matches) draw(clock()); else frame();
}
})();
