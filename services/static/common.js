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

// Shows a QR with a copy button. Copy and paste stands in for the camera for now.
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
