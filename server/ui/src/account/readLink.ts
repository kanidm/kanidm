import { forgetLinkTokenOnLeave, takeLinkToken } from "./linkToken";

takeLinkToken(window.location, window.history);
forgetLinkTokenOnLeave(window);
