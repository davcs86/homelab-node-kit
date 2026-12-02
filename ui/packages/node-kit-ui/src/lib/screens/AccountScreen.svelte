<script lang="ts" module>
	export type AccountScreenProps = {
		user: { username: string; roles: string[] };
		error?: string;
		saved?: boolean;
		busy?: boolean;
		onChangePassword: (change: { current: string; next: string }) => void;
		/** Off when the person has no password here: the password card is not shown. */
		passwordChange?: boolean;
		/** Shows the card that links this account to single sign-on; onLinkSso starts it. */
		ssoLinkAvailable?: boolean;
		ssoLinkBusy?: boolean;
		/** The link just succeeded. */
		ssoLinked?: boolean;
		ssoLinkError?: string;
		onLinkSso?: () => void;
	};
</script>

<script lang="ts">
	import * as Alert from '../components/alert/index.js';
	import { Badge } from '../components/badge/index.js';
	import { Button } from '../components/button/index.js';
	import * as Card from '../components/card/index.js';
	import { Field } from '../components/field/index.js';
	import { Input } from '../components/input/index.js';
	import { PageHeader } from '../components/page-header/index.js';
	import { Spinner } from '../components/spinner/index.js';

	let {
		user,
		error,
		saved = false,
		busy = false,
		onChangePassword,
		passwordChange = true,
		ssoLinkAvailable = false,
		ssoLinkBusy = false,
		ssoLinked = false,
		ssoLinkError,
		onLinkSso
	}: AccountScreenProps = $props();

	let current = $state('');
	let next = $state('');
	let confirm = $state('');
	let mismatch = $state(false);

	// A saved change clears the form, so the passwords do not linger in the page.
	$effect(() => {
		if (saved) current = next = confirm = '';
	});

	function submit(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		mismatch = next !== confirm;
		if (mismatch) return;
		onChangePassword({ current, next });
	}
</script>

<section class="flex flex-col gap-6">
	<PageHeader title="Account" description="Signed in as {user.username}" />
	<Card.Root class="max-w-md">
		<Card.Header>
			<Card.Title>Roles</Card.Title>
		</Card.Header>
		<Card.Content>
			{#if user.roles.length > 0}
				<ul class="flex flex-wrap gap-2" aria-label="Roles">
					{#each user.roles as role (role)}
						<li><Badge variant="secondary">{role}</Badge></li>
					{/each}
				</ul>
			{:else}
				<p class="text-muted-foreground">No roles</p>
			{/if}
		</Card.Content>
	</Card.Root>
	{#if ssoLinkAvailable && onLinkSso}
		<Card.Root class="max-w-md">
			<Card.Header>
				<Card.Title>Single sign-on</Card.Title>
				<Card.Description>
					Link this account to your single sign-on account. You will be asked to sign in there
					again; from then on your roles come from your groups there.
				</Card.Description>
			</Card.Header>
			<Card.Content class="flex flex-col gap-4">
				{#if ssoLinked}
					<Alert.Root>
						<Alert.Description>Your account is linked to single sign-on.</Alert.Description>
					</Alert.Root>
				{/if}
				{#if ssoLinkError}
					<Alert.Root variant="destructive">
						<Alert.Description>{ssoLinkError}</Alert.Description>
					</Alert.Root>
				{/if}
				<Button
					variant="outline"
					class="self-start"
					disabled={ssoLinkBusy}
					onclick={() => onLinkSso()}
				>
					{#if ssoLinkBusy}<Spinner label="Linking" />{/if}
					Link single sign-on
				</Button>
			</Card.Content>
		</Card.Root>
	{/if}
	{#if passwordChange}
		<Card.Root class="max-w-md">
			<Card.Header>
				<Card.Title>Change password</Card.Title>
			</Card.Header>
			<Card.Content class="flex flex-col gap-4">
				{#if saved}
					<Alert.Root>
						<Alert.Description>Your password has been changed.</Alert.Description>
					</Alert.Root>
				{/if}
				{#if error}
					<Alert.Root variant="destructive">
						<Alert.Description>{error}</Alert.Description>
					</Alert.Root>
				{/if}
				<form class="flex flex-col gap-4" onsubmit={submit} aria-busy={busy}>
					<!-- Lets password managers file the new password under the right account. -->
					<input
						type="text"
						name="username"
						autocomplete="username"
						value={user.username}
						readonly
						hidden
					/>
					<Field label="Current password">
						{#snippet children(control)}
							<Input
								{...control}
								name="current-password"
								type="password"
								autocomplete="current-password"
								required
								bind:value={current}
							/>
						{/snippet}
					</Field>
					<Field label="New password">
						{#snippet children(control)}
							<Input
								{...control}
								name="new-password"
								type="password"
								autocomplete="new-password"
								required
								bind:value={next}
							/>
						{/snippet}
					</Field>
					<Field
						label="Repeat the new password"
						error={mismatch ? 'The two new passwords do not match.' : undefined}
					>
						{#snippet children(control)}
							<Input
								{...control}
								name="confirm-password"
								type="password"
								autocomplete="new-password"
								required
								bind:value={confirm}
							/>
						{/snippet}
					</Field>
					<Button type="submit" class="self-start" disabled={busy}>
						{#if busy}<Spinner label="Saving" />{/if}
						Change password
					</Button>
				</form>
			</Card.Content>
		</Card.Root>
	{/if}
</section>
