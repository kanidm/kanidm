import { useEffect, useRef, useState, type SubmitEvent } from "react";
import { useTranslation } from "react-i18next";
import { BackToSignIn } from "@/account/BackToSignIn";
import { PublicMessage } from "@/account/PublicMessage";
import { isCodeRefused, openWithCode } from "@/api/credentials";
import { Field } from "@/components/Field";
import { Button } from "@/components/ui/button";
import { Message } from "@/layout/Message";
import { ErrorNote, Note } from "@/layout/Note";
import { PageTitle } from "@/layout/PageTitle";
import { PublicLayout } from "@/layout/PublicLayout";
import { useSite } from "@/branding/site";
import { SmallLogo } from "@/layout/SiteLogo";
import type { EditorState } from "./CredentialEditor";
import { OpenEditor, useEndText } from "./OpenEditor";
import { useCredentialEditor } from "./useCredentialEditor";

interface Props {
  initialCode: string;
  /** The user has already decided to use the code. */
  startsAtOnce?: boolean;
}

/**
 * Set credentials with a code. This does not use the user's session if there is one, and an error
 * does not mean that it has ended.
 */
export function SetCredentials({ initialCode, startsAtOnce = false }: Props) {
  const { t } = useTranslation();
  const [code, setCode] = useState(initialCode);
  // The editor keeps the first function that it gets.
  const latestCode = useRef(initialCode);
  const [hasLeft, setHasLeft] = useState(false);
  const [hides, setHides] = useState(0);
  const { editor, state } = useCredentialEditor(() => openWithCode(latestCode.current), {
    onHide: () => {
      // Somebody else can come back to this page, and must not get the code or use it.
      latestCode.current = "";
      setCode("");
      setHides((count) => count + 1);
    },
  });

  useEffect(() => {
    if (startsAtOnce) {
      void editor.start();
    }
  }, [editor, startsAtOnce]);

  if (state.name === "open") {
    return (
      <EditorLayout>
        <div className="flex flex-col gap-1">
          <PageTitle>{t("reset.title")}</PageTitle>
          <p className="wrap-anywhere text-muted-foreground">
            {t("reset.intro", { name: state.status.displayName, spn: state.status.spn })}
          </p>
        </div>
        <OpenEditor
          editor={editor}
          state={state}
          onDiscard={() => {
            setHasLeft(true);
            editor.stop();
          }}
        />
      </EditorLayout>
    );
  }
  if (state.name === "saved") {
    return (
      <PublicLayout>
        <PublicMessage
          title={t("reset.savedTitle")}
          description={t("reset.saved")}
          action={t("actions.signIn")}
        />
      </PublicLayout>
    );
  }
  if (hasLeft) {
    return (
      <PublicLayout>
        <PublicMessage
          title={t("reset.leftTitle")}
          description={t("reset.left")}
          action={t("reset.goToSignIn")}
        />
      </PublicLayout>
    );
  }
  return (
    <PublicLayout>
      <CodeForm
        key={hides}
        initialCode={code}
        state={state}
        onSubmit={(value) => {
          latestCode.current = value;
          setCode(value);
          void editor.start();
        }}
      />
    </PublicLayout>
  );
}

/** A page that is as wide as those with a session, without their navigation. */
function EditorLayout({ children }: { children: React.ReactNode }) {
  const { name } = useSite();
  return (
    <div className="min-h-dvh">
      <header className="flex min-h-15 items-center gap-3 border-b bg-card px-5 py-2">
        <SmallLogo isOnCard />
        <span className="min-w-0 text-lg font-semibold wrap-anywhere">
          <bdi>{name}</bdi>
        </span>
      </header>
      <main className="mx-auto flex w-full max-w-narrow-page flex-col gap-5 px-4 pt-5 pb-12 md:px-8 md:pt-7 md:pb-14">
        {children}
      </main>
    </div>
  );
}

function CodeForm({
  initialCode,
  state,
  onSubmit,
}: {
  initialCode: string;
  state: Extract<EditorState, { name: "idle" | "opening" | "failed" | "ended" }>;
  onSubmit: (code: string) => void;
}) {
  const { t } = useTranslation();
  const endText = useEndText();
  const input = useRef<HTMLInputElement>(null);
  const [isMissing, setIsMissing] = useState(false);
  const isBusy = state.name === "opening";
  const error = state.name === "failed" ? state.error : null;
  const isRefused = isCodeRefused(error);

  useEffect(() => input.current?.focus(), []);
  useEffect(() => {
    if (isRefused) {
      input.current?.focus();
    }
  }, [isRefused]);

  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    const code = input.current?.value.trim() ?? "";
    setIsMissing(!code);
    if (!code) {
      input.current?.focus();
    } else if (!isBusy) {
      onSubmit(code);
    }
  };
  let problem: string | null = null;
  if (isMissing) {
    problem = t("reset.enterCode");
  } else if (isRefused) {
    problem = t("reset.badCode");
  }
  return (
    <Message title={t("reset.title")} description={<p>{t("reset.description")}</p>}>
      {state.name === "ended" && <Note>{endText(state.reason)}</Note>}
      {error !== null && !isRefused && <ErrorNote error={error} />}
      <form noValidate onSubmit={submit} className="flex flex-col gap-4.5">
        <Field
          ref={input}
          label={t("reset.code")}
          error={problem}
          name="code"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          defaultValue={initialCode}
          readOnly={isBusy}
        />
        <Button type="submit" focusableWhenDisabled disabled={isBusy}>
          {isBusy ? t("reset.submitting") : t("reset.submit")}
        </Button>
      </form>
      <BackToSignIn />
    </Message>
  );
}
