import { ArrowLeft } from "lucide-react";

export default function WorkspaceBar({ page, data, navigate, canBack, operator }) {
  const scoped = ["Overview", "Security Posture", "Resources", "How It Works"].includes(page);
  return <div className="mb-4 flex flex-wrap items-center justify-between gap-3 text-sm">
    <div className="flex items-center gap-3">
      {canBack && <button onClick={() => history.back()} className="focus-ring flex items-center gap-1 rounded-md border border-sentinel-border bg-white px-3 py-2 font-semibold text-violet-800">
        <ArrowLeft size={16}/>Back
      </button>}
      {page === "Security Posture" && operator && <button className="text-violet-800 underline" onClick={() => navigate("Users")}>All users</button>}
    </div>
    {scoped && data && operator && <div className="flex flex-wrap items-center gap-2 font-medium">
      <label htmlFor="view-user">Viewing user</label>
      <select id="view-user" className="focus-ring max-w-full rounded-md border border-sentinel-border bg-white px-3 py-2"
        value={data.selected.id} onChange={e => navigate(page, Number(e.target.value))}>
        {data.users.map(user => <option key={user.id} value={user.id}>{user.display_name} ({user.username})</option>)}
      </select>
      {data.selected.id !== data.currentUser.id &&
        <button type="button" className="text-violet-800 underline" onClick={() => navigate(page, data.currentUser.id)}>View myself</button>}
    </div>}
  </div>;
}
