import { Logout } from "../components/layout/Session.jsx";
import { useEffect, useRef, useState } from "react";
import { ArrowRight, ArrowUpRight, CheckCircle2, Fingerprint, Laptop, Menu, ShieldCheck, X } from "lucide-react";
import "./public-home.css";

function Terrain() {
  const ref = useRef(null);
  useEffect(() => {
    const ctx = ref.current.getContext("2d");
    ctx.scale(2, 2);
    ctx.globalCompositeOperation = "lighter";
    // Project successive contour lines into a fixed, responsive landscape.
    const peak = x => Math.exp(-x * x);
    for (let row = 0; row < 185; row++) {
      const z = row / 185;
      const ridge = peak((z - 0.34) * 6);
      ctx.beginPath();
      for (let x = 0; x <= 1100; x += 4) {
        const height = 294 * ridge * peak((x - 760 + 130 * z) / 168)
          + 155 * peak((x - 1080 + 440 * z) / 220) * peak((z - 0.78) * 7)
          + 92 * peak((x - 435 - 50 * z) / 106) * peak((z - 0.51) * 8);
        const y = 331 + z * 385 - height + 50 * Math.sin(x / 112 + z * 5)
          + 27 * Math.cos(x / 78 - z * 9) + 12 * Math.sin(x / 35 + z * 19);
        ctx.lineTo(x, y);
        const light = 0.15 + 0.65 * peak((row - 63) / 19) + 0.32 * peak((row - 145) / 10);
        ctx.fillStyle = "rgba(70,158,255," + light + ")";
        ctx.fillRect(x, y, 1.35, 1.35);
      }
      ctx.lineWidth = row % 10 === 0 ? 1 : 0.6;
      ctx.strokeStyle = "rgba(32,90,245," + (0.18 + ridge * 0.27) + ")";
      ctx.stroke();
    }
  }, []);
  return <div className="terrain" aria-hidden="true">
    <canvas ref={ref} width="2200" height="1500" />
    <span className="signal identity"><Fingerprint size={16}/>Identity</span>
    <span className="signal device"><Laptop size={16}/>Device health</span>
    <span className="signal policy"><ShieldCheck size={16}/>Access policy</span>
  </div>;
}

function Brand() {
  return <a className="wordmark" href="/?home"><img src="/cloudsentinel-mark.svg" alt="" />CloudSentinel</a>;
}

function Preview() {
  const [action, setAction] = useState("Read");
  const reading = action === "Read";
  return <section className="wrap demo" id="preview">
    <div>
      <p className="eyebrow">Interactive example</p>
      <h2>Same employee.<br/>Different access.</h2>
      <p className="body-copy">Switch the request from reading a report to deleting it. The employee and device stay the same. The application requires an extra identity check for deletion.</p>
      <a className="more" href="/product.html">How access decisions work <ArrowRight size={17}/></a>
    </div>
    <div className="example">
      <div className="example-head"><strong>Finance portal</strong><span>Example</span></div>
      <div className="context"><Laptop size={18}/> Employee on a healthy Windows device</div>
      <div className="choice" role="group" aria-label="Example request">
        {["Read", "Delete"].map(name => <button key={name} aria-pressed={action === name}
          onClick={() => setAction(name)}>{name}</button>)}
      </div>
      <div key={action} className={reading ? "result" : "result challenge"} aria-live="polite">
        {reading ? <CheckCircle2/> : <Fingerprint/>}
        <div><strong>{reading ? "Allow" : "MFA required"}</strong>
          <p>{reading ? "The employee can view the report." : "Verify identity before deleting the report."}</p>
        </div>
      </div>
    </div>
  </section>;
}

export default function PublicHome({ signedIn = false }) {
  const [expanded, setExpanded] = useState(false);
  return <main className="landing">
    {new URLSearchParams(location.search).get("logout") === "unconfirmed" &&
      <p role="alert" className="bg-amber-50 p-4 text-center text-amber-950">Signed out in this browser. The server could not confirm logout. Your session token may remain valid until it expires.</p>}
    <div className="night">
      <nav className="wrap topbar" aria-label="Main navigation">
        <Brand/>
        <div id="public-links" className={expanded ? "links expanded" : "links"} onClick={() => setExpanded(false)}>
          <a href="#preview">Product</a><a href="#decisions">Audit trail</a><a href="/quickstart.html">Quickstart</a>
        </div>
        <div className="session-links">
          <a className="signin" href="/?signin">{signedIn ? "Workspace" : "Sign in"} <ArrowUpRight size={17}/></a>
          {signedIn && <Logout/>}
        </div>
        <button className="menu" aria-label="Navigation" aria-controls="public-links" aria-expanded={expanded}
          onClick={() => setExpanded(!expanded)}>{expanded ? <X/> : <Menu/>}</button>
      </nav>
      <header className="wrap mast">
        <Terrain/>
        <div className="intro">
          <p className="eyebrow">Adaptive access control</p>
          <h1>Zero trust for<br/><span>internal apps.</span></h1>
          <p className="body-copy">CloudSentinel checks identity, device health and the action an employee requests before granting access.</p>
          <div className="actions"><a href="#preview">Explore a decision <ArrowRight size={19}/></a>
            <a href="/?signup=start">Free early access <ArrowUpRight size={16}/></a></div>
        </div>
      </header>
    </div>
    <Preview/>
    <section id="decisions" className="wrap proof">
      <p className="eyebrow">Audit trail</p>
      <h2>See what the gateway decided.</h2>
      <p className="body-copy">Two recorded requests from one staging application, one second apart. Identifying details have been removed.</p>
      <table><thead><tr><th>Time</th><th>Action</th><th>Risk score</th><th>Decision</th></tr></thead>
        <tbody><tr><td>23:29:19</td><td>Read</td><td>19</td><td>Allow</td></tr>
        <tr><td>23:29:20</td><td>Delete</td><td>19</td><td>MFA required</td></tr></tbody>
      </table>
    </section>
    <footer className="night"><div className="wrap"><Brand/><a href="/quickstart.html">Customer quickstart</a><a href="/?signin">{signedIn ? "Workspace" : "Sign in"}</a></div></footer>
  </main>;
}
