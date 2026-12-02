/** One variable: `parse` returns its value or throws to refuse it. */
export type EnvVar<V> = { name: string; parse: (value: string) => V };

/** For each key of T, the variable that fills it; a key that may be undefined is `optional`. */
export type EnvSpec<T> = {
	[K in keyof T]-?: undefined extends T[K]
		? EnvVar<Exclude<T[K], undefined>> & { optional: true }
		: EnvVar<T[K]> & { optional?: false };
};

/**
 * Reads every variable of `spec` from `env`. An empty variable counts as unset. The error names each
 * missing or refused variable and never a value; variables `spec` does not declare are ignored.
 */
export function loadEnv<T>(spec: EnvSpec<T>, env: Record<string, string | undefined>): T {
	const bad: string[] = [];
	const out: Record<string, unknown> = {};
	for (const [key, v] of Object.entries(spec) as [
		string,
		EnvVar<unknown> & { optional?: boolean }
	][]) {
		const raw = env[v.name];
		if (raw === undefined || raw === '') {
			if (v.optional) out[key] = undefined;
			else bad.push(v.name);
			continue;
		}
		try {
			out[key] = v.parse(raw);
		} catch {
			bad.push(v.name);
		}
	}
	if (bad.length > 0) throw new Error(`invalid environment: ${bad.join(', ')}`);
	return out as T;
}
