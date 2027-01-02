// This must be the first import.
import "@/account/readLink";
import "@fontsource-variable/ibm-plex-sans/wght.css";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/500.css";
import "@/styles/app.css";
import "@/i18n";
import { CSPProvider } from "@base-ui/react/csp-provider";
import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { SiteGate } from "@/branding/site";
import { createAppRouter } from "@/router";
import { createQueryClient } from "@/session/queries";
import { startTheme } from "@/theme/theme";

startTheme();

const root = document.getElementById("root");
if (!root) {
  throw new Error("The page has no root element");
}

const router = createAppRouter();

createRoot(root).render(
  <StrictMode>
    {/* The content security policy blocks the style elements of Base UI. ScrollArea, Select and
        PasswordField need the equivalent rules in app.css before they are used. */}
    <CSPProvider disableStyleElements>
      <QueryClientProvider client={createQueryClient()}>
        <SiteGate>
          <RouterProvider router={router} />
        </SiteGate>
      </QueryClientProvider>
    </CSPProvider>
  </StrictMode>,
);
