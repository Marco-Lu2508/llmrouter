// 3D-Vorschau für .glb/.gltf (three.js, MIT). Gebaut mit esbuild; siehe app/static/vendor/README.md.
import { ACESFilmicToneMapping, AmbientLight, Box3, Color, DirectionalLight, PerspectiveCamera, PMREMGenerator, Scene, Vector3, WebGLRenderer } from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { GLTFLoader } from 'three/addons/loaders/GLTFLoader.js';

// Modell aus einem ArrayBuffer in `el` zeigen; Rückgabe: Aufräumfunktion.
export async function show(el, buffer, opt = {}) {
  const gltf = await new GLTFLoader().parseAsync(buffer, '');
  const r = new WebGLRenderer({ antialias: true, alpha: true, preserveDrawingBuffer: true });
  r.setPixelRatio(Math.min(2, devicePixelRatio || 1));
  r.toneMapping = ACESFilmicToneMapping;
  el.replaceChildren(r.domElement);
  const scene = new Scene(), pm = new PMREMGenerator(r);
  scene.environment = pm.fromScene(new RoomEnvironment(), 0.04).texture;
  if (opt.background) scene.background = new Color(opt.background);
  scene.add(new AmbientLight(0xffffff, 0.3));
  const sun = new DirectionalLight(0xffffff, 1.2); sun.position.set(3, 5, 4); scene.add(sun);
  scene.add(gltf.scene);
  const box = new Box3().setFromObject(gltf.scene), mid = box.getCenter(new Vector3()), size = box.getSize(new Vector3()).length() || 1;
  const cam = new PerspectiveCamera(40, 1, size / 200, size * 20);
  // Umkugel ganz ins Bild: Abstand aus Öffnungswinkel und Seitenverhältnis, dazu etwas Rand
  const half = (20 * Math.PI) / 180, wide = Math.min(1, (el.clientWidth || 4) / (el.clientHeight || 3));
  cam.position.copy(mid).add(new Vector3(0.6, 0.35, 1).normalize().multiplyScalar((size / 2 / Math.sin(Math.atan(Math.tan(half) * wide))) * 1.05));
  const ctl = new OrbitControls(cam, r.domElement);
  ctl.target.copy(mid); ctl.enableDamping = true; ctl.autoRotate = !matchMedia('(prefers-reduced-motion: reduce)').matches; ctl.autoRotateSpeed = 1.2;
  ctl.addEventListener('start', () => { ctl.autoRotate = false; });
  const fit = () => { const w = el.clientWidth || 320, h = el.clientHeight || 240; r.setSize(w, h, false); cam.aspect = w / h; cam.updateProjectionMatrix(); };
  const ro = new ResizeObserver(fit); ro.observe(el); fit();
  let seen = true; const io = new IntersectionObserver((e) => { seen = e[0].isIntersecting; }); io.observe(el);
  r.setAnimationLoop(() => {
    if (!el.isConnected) { stop(); return; }
    if (seen) { ctl.update(); r.render(scene, cam); }
  });
  function stop() { r.setAnimationLoop(null); ro.disconnect(); io.disconnect(); ctl.dispose(); pm.dispose(); r.dispose(); }
  // Standbild der aktuellen Ansicht (als Referenz weiterverwendbar)
  const snapshot = () => new Promise((res) => { r.render(scene, cam); r.domElement.toBlob(res, 'image/png'); });
  return { stop, snapshot };
}
