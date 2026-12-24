import { Menu } from "lucide-react";
import { Logout } from "./Session.jsx";

export default function Header({ organization, page, user, openMenu }) {
  return <header className="workspace-header">
    <button className="lg:hidden" aria-label="Open navigation" onClick={openMenu}><Menu/></button>
    <a href="/?home" className="lg:hidden shrink-0" aria-label="CloudSentinel home">
      <img src="/cloudsentinel-mark.svg" alt="" width="30" height="30"/>
    </a>
    <div className="min-w-0 flex-1">
      <h1 className="truncate text-xl font-semibold tracking-tight">{page}</h1>
      <p className="hidden truncate text-sm text-slate-600 sm:block">Organization: {organization?.name || "Organization unavailable"}</p>
    </div>
    {user && <div className="hidden items-center gap-3 sm:flex">
      <span className="avatar">{user.username.slice(0, 2).toUpperCase()}</span>
      <div className="max-w-40 truncate text-sm font-semibold">{user.username}
        <div className="text-xs font-normal capitalize text-slate-600">{user.role.toLowerCase().replaceAll("_", " ")}</div>
      </div>
    </div>}
    <Logout/>
  </header>;
}
