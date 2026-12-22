import { useState } from "react";
import { ArrowRight, Fingerprint, Laptop, LockKeyhole, ShieldCheck } from "lucide-react";
import Login from "./Login.jsx";
import "./public-home.css";

const examples = [
  { action: "Read", outcome: "Allow", explanation: "The employee can open the application.", Icon: ShieldCheck },
  { action: "Delete", outcome: "MFA required", explanation: "A sensitive action requires an additional identity check.", Icon: Fingerprint }
];

export default function PublicHome(props) {
  const [example, setExample] = useState(examples[0]);
  const { Icon } = example;
  return <main className="cs-home"><nav className="cs-nav" aria-label="Main navigation">
    <a className="cs-brand" href="/"><img src="/cloudsentinel-mark.svg" alt="" />CloudSentinel</a>
    <div><a href="/quickstart.html">Quickstart</a><a href="#signin">Sign in <ArrowRight size={15}/></a></div>
  </nav>
  <header className="cs-hero"><div className="cs-pitch">
    <h1>Access that adapts <em>to risk.</em></h1>
    <p>Give employees access to internal apps based on who they are, the health of their device, and what they’re trying to do.</p>
    <div className="cs-actions"><a className="cs-primary" href="/?signup=start">Free early access <ArrowRight size={17}/></a><a href="/product.html">How it works</a></div>
    <small>New workspace registration opens once email verification is available.</small>
  </div>
  <section className="cs-console" aria-label="Illustrated access decision example">
    <header><span><LockKeyhole size={16}/> Gateway preview</span><small>EXAMPLE</small></header>
    <div className="cs-trace"><div className="cs-node"><Laptop/><span>Device</span></div><i/><img alt="CloudSentinel gateway" src="/cloudsentinel-mark.svg"/><i/><div className="cs-node"><LockKeyhole/><span>App</span></div></div>
    <div className="cs-inspect"><h2>Test application</h2><p>Employee · Healthy Windows device</p>
    <div className="cs-switch" aria-label="Example request action">{examples.map(item=><button key={item.action} aria-pressed={item===example} onClick={()=>setExample(item)}>{item.action}</button>)}</div>
    <div aria-live="polite" className="cs-result"><Icon size={23}/><div><strong>{example.outcome}</strong><p>{example.explanation}</p></div></div></div>
  </section></header>
  <section id="signin" className="cs-signin"><div><h2>Open your workspace.</h2><p>Sign in to review devices, protect an application, and see its access decisions.</p><a href="/quickstart.html">Set up your first application <ArrowRight size={16}/></a></div><Login {...props} embedded/></section>
  </main>;
}
