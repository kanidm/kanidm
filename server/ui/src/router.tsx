import {
  Outlet,
  lazyRouteComponent,
  createRootRoute,
  createRoute,
  createRouter,
  type ErrorComponentProps,
} from "@tanstack/react-router";
import type { TFunction } from "i18next";
import type { ComponentType } from "react";
import { parseUuid } from "@/api/uuid";
import { useLookOfNextPage } from "@/branding/site";
import type { StoredPageView } from "@/layout/usePageView";
import { PublicLayout } from "@/layout/PublicLayout";
import { ApplicationsPage } from "@/pages/ApplicationsPage";
import { AuthoriseFailedPage, AuthorisePage } from "@/pages/AuthorisePage";
import { ConnectedAppPage, ConnectedAppParentLink } from "@/pages/ConnectedAppPage";
import { CredentialsPage } from "@/pages/CredentialsPage";
import { CustomFieldPage } from "@/pages/CustomFieldPage";
import { CustomFieldsPage } from "@/pages/CustomFieldsPage";
import { ErrorPage } from "@/pages/ErrorPage";
import { ExternalFailedPage } from "@/pages/ExternalFailedPage";
import { GroupPage } from "@/pages/GroupPage";
import { GroupsPage } from "@/pages/GroupsPage";
import { LoginPage } from "@/pages/LoginPage";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { OAuth2ClientPage } from "@/pages/OAuth2ClientPage";
import { OAuth2ClientsPage } from "@/pages/OAuth2ClientsPage";
import { PeoplePage } from "@/pages/PeoplePage";
import { PersonPage } from "@/pages/PersonPage";
import { ProfilePage } from "@/pages/ProfilePage";
import { RecoverPage } from "@/pages/RecoverPage";
import { ResetPage } from "@/pages/ResetPage";
import { RevokePage } from "@/pages/RevokePage";
import { ServiceAccountPage } from "@/pages/ServiceAccountPage";
import { ServiceAccountsPage } from "@/pages/ServiceAccountsPage";
import { SessionsPage } from "@/pages/SessionsPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { SignupPage } from "@/pages/SignupPage";
import { VerifySignupPage } from "@/pages/VerifySignupPage";
import { SessionGate } from "@/session/SessionGate";

const rootRoute = createRootRoute({
  component: function Root() {
    useLookOfNextPage();
    return <Outlet />;
  },
});

/** The parent of every page that needs a session. */
const sessionRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: "session",
  component: () => (
    <SessionGate>
      <Outlet />
    </SessionGate>
  ),
  errorComponent: ({ error, reset }) => (
    <PublicLayout>
      <ErrorPage error={error} onRetry={reset} />
    </PublicLayout>
  ),
});

const applicationsRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/",
  component: ApplicationsPage,
});

const profileRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/profile",
  component: ProfilePage,
});

const credentialsRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/credentials",
  component: CredentialsPage,
});

const sessionsRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/sessions",
  component: SessionsPage,
});

const peopleRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/people",
  component: PeoplePage,
});

const personRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/people/$id",
  component: () => {
    const { id } = personRoute.useParams();
    return <PersonPage key={id} id={id} />;
  },
  staticData: { parent: { to: "/people", title: (t) => t("people.title") } },
});

const groupsRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/groups",
  component: GroupsPage,
});

const groupRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/groups/$id",
  component: () => {
    const { id } = groupRoute.useParams();
    return <GroupPage key={id} id={id} />;
  },
  staticData: { parent: { to: "/groups", title: (t) => t("groups.title") } },
});

const clientsRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/oauth2-clients",
  component: OAuth2ClientsPage,
});

const clientRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/oauth2-clients/$id",
  component: () => {
    const { id } = clientRoute.useParams();
    return <OAuth2ClientPage key={id} id={id} />;
  },
  staticData: { parent: { to: "/oauth2-clients", title: (t) => t("clients.title") } },
});

const connectedAppRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/oauth2-clients/$id/apps/$app",
  component: () => {
    const { id, app } = connectedAppRoute.useParams();
    return <ConnectedAppPage key={`${id} ${app}`} id={id} app={app} />;
  },
  staticData: { ParentLink: ConnectedAppParentLink },
});

const provisioningRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/provisioning",
  component: lazyRouteComponent(() => import("@/pages/ProvisioningPage"), "ProvisioningPage"),
});

const destinationRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/provisioning/$id",
  component: lazyRouteComponent(() => import("@/pages/DestinationPage"), "DestinationPage"),
  staticData: { parent: { to: "/provisioning", title: (t) => t("provisioning.title") } },
});

const ruleRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/provisioning/$id/rules/$rule",
  component: lazyRouteComponent(() => import("@/pages/RulePage"), "RulePage"),
  staticData: {
    ParentLink: lazyRouteComponent(() => import("@/pages/RulePage"), "RuleParentLink"),
  },
});

const accountsRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/service-accounts",
  component: ServiceAccountsPage,
});

const accountRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/service-accounts/$id",
  component: () => {
    const { id } = accountRoute.useParams();
    return <ServiceAccountPage key={id} id={id} />;
  },
  staticData: { parent: { to: "/service-accounts", title: (t) => t("accounts.title") } },
});

const customFieldsRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/custom-fields",
  component: CustomFieldsPage,
});

const customFieldRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/custom-fields/$name",
  component: () => {
    const { name } = customFieldRoute.useParams();
    return <CustomFieldPage key={name} name={name} />;
  },
  staticData: { parent: { to: "/custom-fields", title: (t) => t("fields.title") } },
});

const settingsRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/settings",
  component: SettingsPage,
});

const brandingRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "/settings/branding",
  component: lazyRouteComponent(() => import("@/pages/BrandingPage"), "BrandingPage"),
  staticData: { parent: { to: "/settings", title: (t) => t("settings.title") } },
});

const notFoundRoute = createRoute({
  getParentRoute: () => sessionRoute,
  path: "$",
  component: NotFoundPage,
});

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login",
  component: LoginPage,
  // `safeReturnTo` decides whether to use it.
  validateSearch: ({ return_to }): { return_to?: string } =>
    typeof return_to === "string" ? { return_to } : {},
});

/**
 * Another site can choose this, so do not show any other text. The router keeps the original value of
 * a parameter that is missing here.
 */
const validateOperationId = ({ opid }: Record<string, unknown>): { opid: string | undefined } => ({
  opid: parseUuid(opid) ?? undefined,
});

const externalFailedRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login/external-failed",
  component: ExternalFailedPage,
  validateSearch: validateOperationId,
});

const authoriseRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/authorise",
  component: AuthorisePage,
  validateSearch: ({ tx }): { tx: string | undefined } => ({ tx: parseUuid(tx) ?? undefined }),
});

const authoriseFailedRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/authorise/failed",
  component: AuthoriseFailedPage,
  validateSearch: validateOperationId,
});

const recoverRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/recover",
  component: RecoverPage,
});

const signupRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/signup",
  component: SignupPage,
});

// `takeLinkToken` has removed the tokens from these addresses.
const verifySignupRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/signup/verify",
  component: VerifySignupPage,
});

const resetRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/reset",
  component: ResetPage,
});

const revokeRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/revoke",
  component: RevokePage,
});

export function createAppRouter() {
  return createRouter({
    routeTree: rootRoute.addChildren([
      sessionRoute.addChildren([
        applicationsRoute,
        profileRoute,
        credentialsRoute,
        sessionsRoute,
        peopleRoute,
        personRoute,
        groupsRoute,
        groupRoute,
        clientsRoute,
        clientRoute,
        connectedAppRoute,
        provisioningRoute,
        destinationRoute,
        ruleRoute,
        accountsRoute,
        accountRoute,
        customFieldsRoute,
        customFieldRoute,
        settingsRoute,
        brandingRoute,
        notFoundRoute,
      ]),
      loginRoute,
      externalFailedRoute,
      authoriseRoute,
      authoriseFailedRoute,
      recoverRoute,
      signupRoute,
      verifySignupRoute,
      resetRoute,
      revokeRoute,
    ]),
    basepath: "/ui",
    defaultErrorComponent: ({ error, reset }: ErrorComponentProps) => (
      <ErrorPage error={error} onRetry={reset} />
    ),
  });
}

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
  interface HistoryState {
    view?: StoredPageView;
  }
  interface StaticDataRouteOption {
    /** The list that the page belongs to, for a link in the top bar. */
    parent?: {
      to:
        | "/people"
        | "/groups"
        | "/oauth2-clients"
        | "/provisioning"
        | "/service-accounts"
        | "/custom-fields"
        | "/settings";
      title: (t: TFunction) => string;
    };
    /** The same for a page that belongs to one entry, whose name the link has to load. */
    ParentLink?: ComponentType;
  }
}
