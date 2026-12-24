import { LogOut } from "lucide-react";
import { setToken } from "../../services/api";

export function HomeLink() {
  return <a href="/?home" className="workspace-brand" aria-label="CloudSentinel home">
    <img src="/cloudsentinel-mark.svg" alt="" width="36" height="36" />
    <span>CloudSentinel<small>Zero Trust Control</small></span>
  </a>;
}

export function Logout() {
  function signOut() {
    setToken(null);
    window.location.replace("/");
  }
  return <button type="button" className="workspace-logout" onClick={signOut}>
    <LogOut size={16} aria-hidden="true" /> Log out
  </button>;
}
