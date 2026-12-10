import * as T from './vendor/three.js';

const canvas = document.querySelector('#case-scene');
const renderer = new T.WebGLRenderer({canvas, alpha:true, antialias:true});
const scene = new T.Scene();
const camera = new T.OrthographicCamera(-4,4,2.4,-2.4,.1,50);
camera.position.set(6,5,8);
camera.lookAt(0,0,0);
scene.add(new T.HemisphereLight(0xfff8dd,0x35463c,2.2));
const lamp = new T.DirectionalLight(0xffffff,2);
lamp.position.set(-2,6,4);
scene.add(lamp);
const steps = [...document.querySelectorAll('.step')];
const folders = steps.map((step,i) => {
  const folder = new T.Group();
  const cover = new T.MeshStandardMaterial({color:0xbba777});
  const board = new T.Mesh(new T.BoxGeometry(3,.13,1.9),cover);
  const tab = new T.Mesh(new T.BoxGeometry(.64,.13,.34),cover);
  tab.position.set(-1.1+i*.54,0,-1);
  folder.add(board,tab);
  folder.position.set(0,i*.32-.65,0);
  scene.add(folder);
  return folder;
});
function draw(){
  const active = steps.findIndex(step => step.hasAttribute('aria-current'));
  folders.forEach((folder,i) => {
    folder.position.x = i===active ? -.72 : 0;
    folder.position.z = i===active ? .85 : 0;
    folder.children[0].material.color.setHex(i===active ? 0xdf6535 : 0xb6a57b);
  });
  const ratio = canvas.clientWidth/canvas.clientHeight;
  camera.left = -2.35*ratio;
  camera.right = 2.35*ratio;
  camera.updateProjectionMatrix();
  renderer.setSize(canvas.clientWidth,canvas.clientHeight,false);
  renderer.render(scene,camera);
}
new MutationObserver(draw).observe(document.querySelector('.steps'),{subtree:true,attributes:true,attributeFilter:['aria-current']});
new ResizeObserver(draw).observe(canvas);
