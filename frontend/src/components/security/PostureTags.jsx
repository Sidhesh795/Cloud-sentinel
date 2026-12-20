import { Badge } from "../common/Badge.jsx";
import { tagTone, titleCase } from "../../utils/format.js";

export default function PostureTags({ tags = [] }) {
  if (!tags.length) return <div className="text-sm text-slate-600">No posture tags reported.</div>;
  return (
    <div className="flex flex-wrap gap-2">
      {tags.filter((tag, i) => tags.findIndex(other => other.tag === tag.tag && other.severity === tag.severity) === i).map((tag) => (
        <Badge key={`${tag.tag}-${tag.severity}`} className={tagTone(tag.severity)}>
          {titleCase(tag.tag)}
        </Badge>
      ))}
    </div>
  );
}
