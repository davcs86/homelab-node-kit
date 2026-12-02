<script lang="ts" module>
	export type LoginScreenProps = {
		appName: string;
		error?: string;
		busy?: boolean;
		ssoAvailable?: boolean;
		onSubmit: (credentials: { username: string; password: string }) => void;
		onSso?: () => void;
	};
</script>

<script lang="ts">
	import * as Alert from '../components/alert/index.js';
	import { Button } from '../components/button/index.js';
	import * as Card from '../components/card/index.js';
	import { Field } from '../components/field/index.js';
	import { Input } from '../components/input/index.js';
	import { Spinner } from '../components/spinner/index.js';

	let {
		appName,
		error,
		busy = false,
		ssoAvailable = false,
		onSubmit,
		onSso
	}: LoginScreenProps = $props();

	let username = $state('');
	let password = $state('');

	function submit(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		onSubmit({ username, password });
	}
</script>

<main class="flex min-h-screen items-center justify-center bg-background p-4 text-foreground">
	<Card.Root class="w-full max-w-sm">
		<Card.Header>
			<Card.Title level={1}>{appName}</Card.Title>
			<Card.Description>Sign in to continue</Card.Description>
		</Card.Header>
		<Card.Content class="flex flex-col gap-4">
			{#if error}
				<Alert.Root variant="destructive">
					<Alert.Description>{error}</Alert.Description>
				</Alert.Root>
			{/if}
			<form class="flex flex-col gap-4" onsubmit={submit} aria-busy={busy}>
				<Field label="Username">
					{#snippet children(control)}
						<Input
							{...control}
							name="username"
							autocomplete="username"
							autocapitalize="none"
							spellcheck={false}
							required
							bind:value={username}
						/>
					{/snippet}
				</Field>
				<Field label="Password">
					{#snippet children(control)}
						<Input
							{...control}
							name="password"
							type="password"
							autocomplete="current-password"
							required
							bind:value={password}
						/>
					{/snippet}
				</Field>
				<Button type="submit" disabled={busy}>
					{#if busy}<Spinner label="Signing in" />{/if}
					Sign in
				</Button>
			</form>
			{#if ssoAvailable && onSso}
				<Button variant="outline" disabled={busy} onclick={() => onSso()}>Sign in with SSO</Button>
			{/if}
		</Card.Content>
	</Card.Root>
</main>
