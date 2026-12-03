import { describe, expect, it } from "vitest";
import {
	FLATNET_PATCHMON_ORIGIN,
	shouldStartFlatnetOidc,
} from "../../utils/flatnetOidcRecovery";

const base = {
	origin: FLATNET_PATCHMON_ORIGIN,
	search: "",
	explicitLogout: null,
	attempted: null,
	config: { enabled: true, disableLocalAuth: true, passwordFallback: false },
	configFailed: false,
};

describe("Flatnet automatic OIDC recovery", () => {
	it("starts OIDC for an expired OIDC-only session", () => {
		expect(shouldStartFlatnetOidc(base)).toBe(true);
	});
	it("recovers via top-level navigation when proxy auth blocks config XHR", () => {
		expect(
			shouldStartFlatnetOidc({ ...base, config: null, configFailed: true }),
		).toBe(true);
	});
	it.each([
		{ search: "?error=Authentication+failed" },
		{ search: "?oidc=success" },
		{ search: "?logout=1" },
		{ explicitLogout: "true" },
		{ attempted: "true" },
		{ origin: "https://other.example" },
		{ origin: "http://patchmon.app.flatnet.nz" },
		{ origin: "https://patchmon.app.flatnet.nz.evil.example" },
		{ config: { enabled: false, disableLocalAuth: false } },
		{ config: { enabled: true, disableLocalAuth: false } },
		{
			config: { enabled: true, disableLocalAuth: true, passwordFallback: true },
		},
	])("does not automatically navigate for %j", (overrides) => {
		expect(shouldStartFlatnetOidc({ ...base, ...overrides })).toBe(false);
	});
});
