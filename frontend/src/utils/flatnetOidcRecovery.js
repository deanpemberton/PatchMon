// Flatnet opts into automatic OIDC recovery on its exact HTTPS origin.
// This is navigation UX only. Neither this marker nor the hostname grants auth.
export const AUTO_OIDC_ATTEMPT = "flatnet_auto_oidc_attempted";
export const FLATNET_PATCHMON_ORIGIN = "https://patchmon.app.flatnet.nz";
export const OIDC_LOGIN_PATH = "/api/v1/auth/oidc/login";

export function shouldStartFlatnetOidc({
	origin,
	search,
	explicitLogout,
	attempted,
	config,
	configFailed,
}) {
	if (
		origin !== FLATNET_PATCHMON_ORIGIN ||
		search ||
		explicitLogout ||
		attempted
	) {
		return false;
	}
	// When the forward-auth session has expired, an XHR may be redirected
	// to Authelia and cannot complete interactive authentication. A top-level
	// navigation to the same-origin native OIDC route can do so.
	return (
		configFailed === true ||
		(config?.enabled === true &&
			config?.disableLocalAuth === true &&
			config?.passwordFallback !== true)
	);
}
