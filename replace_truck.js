const fs = require('fs');
const path = require('path');

const filePath = path.join(__dirname, 'ids-app.js');
const lines = fs.readFileSync(filePath, 'utf-8').split('\n');

const startStr = 'const truckGroup = new THREE.Group();';
const endStr = 'window.activeWheels = [];';

let startIndex = -1;
let endIndex = -1;

for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(startStr) && startIndex === -1) {
        startIndex = i;
    }
    if (lines[i].includes(endStr) && startIndex !== -1 && endIndex === -1) {
        endIndex = i;
    }
}

if (startIndex !== -1 && endIndex !== -1) {
    const newCode = `    const truckGroup = new THREE.Group();
    scene.add(truckGroup);

    if (infoEl) infoEl.textContent = 'Loading High-Res Truck Model...';

    // Add Underglow before model loads
    const underglowColor = 0x00d4ff; // Neon cyan
    const underglowCab = new THREE.PointLight(underglowColor, 8, 10);
    underglowCab.position.set(0, 0.2, 5.5);
    truckGroup.add(underglowCab);
    
    const underglowTrailer = new THREE.PointLight(underglowColor, 15, 20);
    underglowTrailer.position.set(0, 0.5, -3.0);
    truckGroup.add(underglowTrailer);

    window.activeWheels = [];
    window.truckState = { speed: 0.04, steer: 0, shake: 0, activeAttack: null, isEngineOn: true };

    const loader = new THREE.GLTFLoader();
    loader.load('free_concept_car_004_-_public_domain_cc0.glb', (gltf) => {
      const model = gltf.scene;
      
      // Center the model properly and rotate if necessary
      const box = new THREE.Box3().setFromObject(model);
      const center = box.getCenter(new THREE.Vector3());
      const size = box.getSize(new THREE.Vector3());
      
      model.position.x += (model.position.x - center.x);
      model.position.y += (model.position.y - center.y) + size.y / 2; // Sit on ground
      model.position.z += (model.position.z - center.z);
      
      model.scale.set(3.5, 3.5, 3.5); // Adjust scale

      model.traverse((child) => {
        if (child.isMesh) {
          child.castShadow = true;
          child.receiveShadow = true;
          
          if (child.material) {
            // Apply environment map for ultra-realistic reflections
            child.material.envMap = envMap;
            child.material.envMapIntensity = 1.5;
            child.material.needsUpdate = true;

            // Cyberpunk enhancements
            const matName = child.material.name ? child.material.name.toLowerCase() : '';
            if (matName.includes('glass')) {
              child.material.transparent = true;
              child.material.opacity = 0.8;
              child.material.color.setHex(0x22222a);
            } else if (matName.includes('body') || matName.includes('paint')) {
              child.material.color.setHex(0x0a0a0f);
              child.material.metalness = 0.9;
              child.material.roughness = 0.1;
              if (child.material.emissive) {
                 child.material.emissive.setHex(0x001122);
                 child.material.emissiveIntensity = 0.5;
              }
            } else if (matName.includes('light') || matName.includes('emissive')) {
              child.material.emissiveIntensity = 3.0;
              child.material.color.setHex(0x00d4ff);
              if (child.material.emissive) child.material.emissive.setHex(0x00d4ff);
            }
          }
        }
      });

      truckGroup.add(model);
      
      // Attempt to identify wheels so they can spin
      model.traverse((child) => {
         const name = child.name ? child.name.toLowerCase() : '';
         if (name.includes('wheel') || name.includes('tire') || name.includes('rim')) {
            window.activeWheels.push(child);
         }
      });

      if (infoEl) infoEl.textContent = \`High-Res Model Loaded | \${window.activeWheels.length} Wheels detected | Drag to rotate\`;
    }, undefined, (error) => {
      console.error('Error loading truck model:', error);
      if (infoEl) infoEl.textContent = 'Error loading 3D model.';
    });`;

    // Actually, we want to replace up to `window.activeWheels = [];`
    // And also we should remove the `scene.add(truckGroup)` that was after it.
    // Let's just find the end index properly. We want to remove up to `window.truckState = { speed: 0.04, steer: 0, shake: 0, activeAttack: null, isEngineOn: true };`
    let finalEndIndex = endIndex;
    for (let i = endIndex; i < lines.length; i++) {
        if (lines[i].includes('window.truckState = ')) {
            finalEndIndex = i;
            break;
        }
    }

    // We also need to make sure we remove `scene.add(truckGroup)` if it's there.
    lines.splice(startIndex, finalEndIndex - startIndex + 1, newCode);
    fs.writeFileSync(filePath, lines.join('\n'), 'utf-8');
    console.log('Successfully replaced procedural truck with GLTF loader.');
} else {
    console.log('Could not find start or end index:', startIndex, endIndex);
}
