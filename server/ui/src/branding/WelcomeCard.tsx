import { cn } from "cn";
import { useTranslation } from "react-i18next";
import { Card } from "@/components/Card";
import { IsolatedText } from "./IsolatedText";
import { isolate } from "./names";
import { useImageStatus, useSite } from "./site";

/** Greets the user above their applications, if the theme has that. */
export function WelcomeCard({
  heading,
  name,
}: {
  /** What to say in place of the usual greeting. */
  heading: string | null;
  name: string;
}) {
  const { t } = useTranslation();
  const source = useSite().look.images.sign_in_compact;
  const { state, events } = useImageStatus(source);
  const isLoaded = state === "loaded";
  return (
    <div className="@container basis-full">
      <Card className="flex min-h-32 items-stretch overflow-hidden p-0 @lg:min-h-38">
        {source && state !== "failed" && (
          <div
            className={cn(
              "pointer-events-none grid w-32 shrink-0 place-items-center border-r border-transparent p-3 select-none @lg:w-38",
              isLoaded && "border-art-plain-line bg-art-plain",
            )}
          >
            <img
              key={source}
              src={source}
              alt=""
              className={cn("h-26 w-full object-contain @lg:h-31.5", !isLoaded && "opacity-0")}
              {...events}
            />
          </div>
        )}
        <h2 className="min-w-0 self-center px-5 py-4 text-[1.375rem] leading-tight font-semibold tracking-[-0.01em] text-balance wrap-anywhere @lg:px-7 @lg:py-5 @lg:text-2xl">
          <IsolatedText>
            {heading === null
              ? t("applications.welcome", { name: isolate(name) })
              : isolate(heading)}
          </IsolatedText>
        </h2>
      </Card>
    </div>
  );
}
