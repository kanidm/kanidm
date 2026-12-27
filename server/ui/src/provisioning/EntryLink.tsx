import { Link } from "@tanstack/react-router";
import type { Entry } from "@/api/entry";
import { pageOf } from "@/administration/kinds";
import { titleOf } from "@/entry/describe";

/** The name of a person or group, as a link if the user can see it. */
export function EntryLink({ uuid, entry }: { uuid: string; entry: Entry | undefined }) {
  const page = entry && pageOf(entry);
  if (!page) {
    return entry ? titleOf(entry) : uuid;
  }
  return (
    <Link to={page} params={{ id: uuid }} className="font-medium text-link hover:underline">
      {titleOf(entry)}
    </Link>
  );
}
