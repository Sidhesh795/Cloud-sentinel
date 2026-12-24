import { HomeLink } from "./Session.jsx";
import { CreditCard, Activity, Building2, ClipboardList, Cloud, KeyRound, Laptop, LayoutDashboard, ShieldAlert, Users, Workflow } from "lucide-react";

const items = [
  ["Overview", LayoutDashboard],
  ["Organization", Building2],
  ["Users", Users],
  ["Devices", Laptop],
  ["Security Posture", ShieldAlert],
  ["How It Works", Workflow],
  ["Resources", Cloud],
  ["Incidents", Activity],
  ["Audit Logs", ClipboardList],
  ["Account Security", KeyRound]
];

export default function Sidebar({ admin, current, operator, onNavigate }) {
  const visible = operator ? [...items, ["Agent Enrollment", Laptop], ["Host Mapping", Cloud], ["Behavior Review", Activity]] : items;
  if (admin && operator) visible.splice(2, 0, ["Billing", CreditCard]);
  return (
    <aside className="workspace-sidebar">
      <HomeLink/>
      <nav aria-label="Workspace">
        {visible.map(([label, Icon]) => (
          <button
            key={label}
            onClick={() => onNavigate(label)}
            aria-current={current === label ? "page" : undefined}
          >
            <Icon className="h-4 w-4" />
            {label}
          </button>
        ))}
      </nav>
    </aside>
  );
}
