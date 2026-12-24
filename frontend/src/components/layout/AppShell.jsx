import { useRef } from "react";
import Header from "./Header.jsx";
import Sidebar from "./Sidebar.jsx";

export default function AppShell({ admin, operator, page, onNavigate, organization, user, children }) {
  const drawer = useRef(null);
  const sidebar = <Sidebar admin={admin} operator={operator} current={page} onNavigate={next => {
    drawer.current.close();
    onNavigate(next);
  }} />;
  return <div className="workspace">
    <div className="hidden lg:block">{sidebar}</div>
    <dialog ref={drawer} aria-label="Navigation" onClick={event => {
      if (event.target === drawer.current) drawer.current.close();
    }}>
      {sidebar}
      <button className="drawer-close" onClick={() => drawer.current.close()}>Close menu</button>
    </dialog>
    <div className="min-w-0 flex-1">
      <Header page={page} user={user} organization={organization} openMenu={() => drawer.current.showModal()}/>
      <main key={page} className="workspace-main">{children}</main>
    </div>
  </div>;
}
