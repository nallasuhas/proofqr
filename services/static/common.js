// Shared by the three pages. Text always goes in with textContent, never as HTML.
const $ = id => document.getElementById(id);
const LABELS = { age_over_18: "Over 18", age_over_60: "Over 60", name: "Name", date_of_birth: "Date of birth", state: "State" };
const names = claims => claims.map(c => LABELS[c]).join(", ");
const answer = v => v === true ? "Yes" : v === false ? "No" : v;
const facts = claims => Object.entries(claims).map(([k, v]) => `${LABELS[k]}: ${answer(v)}`).join(" · ");

async function call(path, body) {
  let reply;
  try {
    reply = await fetch(path, body === undefined ? {} :
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  } catch { throw Error("This program is not running."); }
  const data = await reply.json();
  if (!reply.ok) throw Error(typeof data.detail === "string" ? data.detail : "Please check the details entered.");
  return data;
}

function show(id, text, style = "") {
  const box = document.createElement("div");
  box.className = "box " + style;
  box.textContent = text;
  $(id).replaceChildren(box);
  return box;
}

// Runs a button's action and shows any error in the given place.
function onClick(button, errorPlace, action) {
  $(button).onclick = async () => {
    try { await action(); } catch (error) { show(errorPlace, error.message, "bad"); }
  };
}

// Shows a QR to scan, with a copy button for when there is no camera.
function showQr(id, result, alt) {
  const image = new Image();
  image.src = result.qr;
  image.alt = alt;
  const copy = document.createElement("button");
  copy.className = "alt";
  copy.textContent = "Copy code";
  copy.onclick = async () => {
    await navigator.clipboard.writeText(result.code);
    copy.textContent = "Copied";
  };
  $(id).replaceChildren(image, copy);
}

// Sends one picture to this page's own program, which looks for a QR code in it.
async function readPicture(source, width, height) {
  const scale = Math.min(1, 1920 / Math.max(width, height)), canvas = document.createElement("canvas");
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  canvas.getContext("2d").drawImage(source, 0, 0, canvas.width, canvas.height);
  const jpeg = await new Promise(done => canvas.toBlob(done, "image/jpeg", 0.92));
  const reply = await fetch("/scan", { method: "POST", headers: { "Content-Type": "image/jpeg" }, body: jpeg });
  if (!reply.ok) throw Error("The picture could not be read.");
  return (await reply.json()).code;
}

const CAMERA_ERRORS = { NotAllowedError: "Camera permission was refused.", NotFoundError: "No camera was found.",
                        NotReadableError: "Another program is using the camera." };

// Adds "Scan with camera" and "Use a photo". Calls onCode once a code starting with prefix is found.
function addScanner(place, prefix, onCode) {
  const camera = document.createElement("button"), photo = document.createElement("button");
  const file = document.createElement("input"), video = document.createElement("video"), note = document.createElement("div");
  camera.textContent = "Scan with camera";
  photo.textContent = "Use a photo";
  photo.className = "alt";
  file.type = "file";
  file.accept = "image/*";
  file.hidden = video.hidden = true;
  video.muted = video.playsInline = true;
  note.id = place + "Note";
  note.setAttribute("aria-live", "polite");
  $(place).append(camera, photo, file, video, note);

  let stream = null;
  function stop() {
    if (stream) stream.getTracks().forEach(track => track.stop());   // turns the camera light off
    stream = null;
    video.hidden = true;
    camera.textContent = "Scan with camera";
  }

  // Returns true once the right kind of code has been handed over.
  function accept(code) {
    if (!code) return false;
    if (!code.startsWith(prefix)) { show(note.id, "That is a different kind of QR code.", "bad"); return false; }
    stop();
    show(note.id, "Code read.", "ok");
    onCode(code);
    return true;
  }

  camera.onclick = async () => {
    if (stream) { stop(); note.replaceChildren(); return; }
    if (!navigator.mediaDevices) {
      show(note.id, "The camera only works on localhost or HTTPS. Use a photo instead.", "bad");
      return;
    }
    try {
      const mine = stream = await navigator.mediaDevices.getUserMedia(
        { video: { facingMode: "environment", width: { ideal: 1920 }, height: { ideal: 1080 } } });
      video.srcObject = stream;
      video.hidden = false;
      camera.textContent = "Stop camera";
      show(note.id, "Hold the code steady and fill most of the picture.");
      await video.play();
      const giveUp = Date.now() + 60000;
      while (stream === mine) {
        if (accept(await readPicture(video, video.videoWidth, video.videoHeight))) return;
        if (Date.now() > giveUp) { stop(); show(note.id, "No code found. Try again, or use a photo.", "bad"); return; }
        await new Promise(next => setTimeout(next, 100));
      }
    } catch (error) {
      stop();
      show(note.id, CAMERA_ERRORS[error.name] || error.message, "bad");
    }
  };

  photo.onclick = () => file.click();
  file.onchange = async () => {
    if (!file.files.length) return;
    stop();
    try {
      const picture = await createImageBitmap(file.files[0]);
      const code = await readPicture(picture, picture.width, picture.height);
      if (!accept(code) && !code) show(note.id, "No code found in that photo. Move closer and avoid glare.", "bad");
    } catch { show(note.id, "That file could not be read as a photo.", "bad"); }
    file.value = "";
  };
}

function claimBoxes(id, ticked) {
  for (const claim in LABELS) {
    const label = document.createElement("label"), box = document.createElement("input");
    box.type = "checkbox";
    box.value = claim;
    box.checked = ticked.includes(claim);
    label.append(box, " " + LABELS[claim]);
    $(id).append(label);
  }
}
const tickedClaims = id => [...document.querySelectorAll(`#${id} input:checked`)].map(b => b.value);
