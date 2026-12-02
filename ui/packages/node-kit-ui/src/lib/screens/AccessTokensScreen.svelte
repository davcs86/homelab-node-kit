<script lang="ts" module>
	export type AccessTokensScreenProps = {
		/** `expiresAt` is an ISO 8601 timestamp. */
		tokens: { id: string; name: string; scopes: string[]; expiresAt: string }[];
		/** Every scope a token can be given. */
		scopes: string[];
		/** The token just created: shown while this prop holds it, never kept; a new value clears the form. */
		created?: { name: string; token: string };
		/** Shown with the new-token form. */
		createError?: string;
		/** Shown in the revoke dialog. */
		revokeError?: string;
		busy?: boolean;
		/** Set false when a revoke starts and true when it succeeds; true closes the dialog. */
		revoked?: boolean;
		/** `ttl` is the lifetime in seconds. */
		onCreate: (token: { name: string; scopes: string[]; ttl: number }) => void;
		onRevoke: (id: string) => void;
		/** The user is done with the created token; the app clears `created`. */
		onDismissCreated: () => void;
	};
</script>

<script lang="ts">
	import * as Alert from '../components/alert/index.js';
	import { Badge } from '../components/badge/index.js';
	import { Button } from '../components/button/index.js';
	import * as Card from '../components/card/index.js';
	import * as Dialog from '../components/dialog/index.js';
	import { Field } from '../components/field/index.js';
	import { Input } from '../components/input/index.js';
	import { PageHeader } from '../components/page-header/index.js';
	import { Spinner } from '../components/spinner/index.js';
	import * as Table from '../components/table/index.js';

	type Token = AccessTokensScreenProps['tokens'][number];

	let {
		tokens,
		scopes,
		created,
		createError,
		revokeError,
		busy = false,
		revoked = false,
		onCreate,
		onRevoke,
		onDismissCreated
	}: AccessTokensScreenProps = $props();

	const DAY = 24 * 60 * 60;
	const LIFETIMES = [7, 30, 90, 365].map((days) => ({
		label: `${days} days`,
		seconds: days * DAY
	}));
	const dateFormat = new Intl.DateTimeFormat('en-US', { dateStyle: 'medium', timeZone: 'UTC' });

	let name = $state('');
	let chosenScopes = $state<string[]>([]);
	let ttl = $state(30 * DAY);
	let copyResult = $state('');
	let tokenInput = $state<HTMLInputElement | null>(null);
	let revoking = $state<Token | null>(null);

	$effect(() => {
		copyResult = '';
		if (created) {
			name = '';
			chosenScopes = [];
		}
	});

	$effect(() => {
		if (revoked) revoking = null;
	});

	function submit(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		onCreate({ name, scopes: [...chosenScopes], ttl });
	}

	async function copy(token: string) {
		try {
			await navigator.clipboard.writeText(token);
			copyResult = 'Copied';
		} catch {
			tokenInput?.focus();
			tokenInput?.select();
			copyResult = 'Could not copy. The token is selected; copy it by hand.';
		}
	}

	function revoke() {
		if (!revoking) return;
		onRevoke(revoking.id);
	}
</script>

{#snippet errorAlert(message: string | undefined)}
	{#if message}
		<Alert.Root variant="destructive">
			<Alert.Description>{message}</Alert.Description>
		</Alert.Root>
	{/if}
{/snippet}

<section class="flex flex-col gap-6" aria-busy={busy}>
	<PageHeader title="Access tokens">
		{#snippet actions()}
			{#if busy}<Spinner label="Working" />{/if}
		{/snippet}
	</PageHeader>
	{#if created}
		<Alert.Root>
			<Alert.Title>Token {created.name} created</Alert.Title>
			<Alert.Description class="flex flex-col gap-3">
				<p>Copy the token now. It is not shown again.</p>
				<Field label="New token">
					{#snippet children(control)}
						<div class="flex gap-2">
							<Input
								{...control}
								bind:ref={tokenInput}
								class="font-mono"
								readonly
								value={created.token}
							/>
							<Button variant="outline" onclick={() => copy(created.token)}>Copy the token</Button>
						</div>
					{/snippet}
				</Field>
				<p aria-live="polite" class="text-sm">{copyResult}</p>
				<Button class="self-start" onclick={() => onDismissCreated()}>Done</Button>
			</Alert.Description>
		</Alert.Root>
	{/if}
	<Card.Root class="max-w-md">
		<Card.Header>
			<Card.Title>New token</Card.Title>
		</Card.Header>
		<Card.Content class="flex flex-col gap-4">
			{@render errorAlert(createError)}
			<form class="flex flex-col gap-4" onsubmit={submit}>
				<Field label="Name">
					{#snippet children(control)}
						<Input {...control} name="name" autocomplete="off" required bind:value={name} />
					{/snippet}
				</Field>
				<fieldset class="flex flex-col">
					<legend class="pb-1 text-sm font-medium">Scopes</legend>
					{#each scopes as scope (scope)}
						<label class="flex min-h-11 items-center gap-3">
							<input
								type="checkbox"
								class="size-4 accent-primary"
								value={scope}
								bind:group={chosenScopes}
							/>
							{scope}
						</label>
					{/each}
				</fieldset>
				<Field label="Expires after">
					{#snippet children(control)}
						<select
							{...control}
							name="ttl"
							bind:value={ttl}
							class="h-(--control-height) w-full rounded-lg border border-input bg-background px-3 text-base text-foreground"
						>
							{#each LIFETIMES as lifetime (lifetime.seconds)}
								<option value={lifetime.seconds}>{lifetime.label}</option>
							{/each}
						</select>
					{/snippet}
				</Field>
				<Button type="submit" class="self-start" disabled={busy}>Create token</Button>
			</form>
		</Card.Content>
	</Card.Root>
	{#if tokens.length === 0}
		<p class="text-muted-foreground">No access tokens.</p>
	{:else}
		<Table.Root label="Access tokens">
			<Table.Caption class="sr-only">Access tokens</Table.Caption>
			<Table.Header>
				<Table.Row>
					<Table.Head>Name</Table.Head>
					<Table.Head>Scopes</Table.Head>
					<Table.Head>Expires</Table.Head>
					<Table.Head><span class="sr-only">Actions</span></Table.Head>
				</Table.Row>
			</Table.Header>
			<Table.Body>
				{#each tokens as token (token.id)}
					<Table.Row>
						<Table.Head scope="row" class="font-medium text-foreground">{token.name}</Table.Head>
						<Table.Cell>
							<ul class="flex flex-wrap gap-1">
								{#each token.scopes as scope (scope)}
									<li><Badge variant="outline">{scope}</Badge></li>
								{/each}
							</ul>
						</Table.Cell>
						<Table.Cell>
							<time datetime={token.expiresAt}>{dateFormat.format(new Date(token.expiresAt))}</time>
						</Table.Cell>
						<Table.Cell class="text-right">
							<Button
								variant="outline"
								size="sm"
								disabled={busy}
								aria-label="Revoke {token.name}"
								onclick={() => (revoking = token)}
							>
								Revoke
							</Button>
						</Table.Cell>
					</Table.Row>
				{/each}
			</Table.Body>
		</Table.Root>
	{/if}
</section>

<Dialog.Root
	open={revoking !== null}
	onOpenChange={(open) => {
		if (!open) revoking = null;
	}}
>
	{#if revoking}
		<Dialog.Content>
			<Dialog.Header>
				<Dialog.Title>Revoke {revoking.name}?</Dialog.Title>
				<Dialog.Description>Anything using this token loses access at once.</Dialog.Description>
			</Dialog.Header>
			{@render errorAlert(revokeError)}
			<Dialog.Footer>
				<Dialog.Close>
					{#snippet child({ props })}
						<Button variant="outline" {...props}>Cancel</Button>
					{/snippet}
				</Dialog.Close>
				<Button variant="destructive" disabled={busy} onclick={revoke}>Revoke</Button>
			</Dialog.Footer>
		</Dialog.Content>
	{/if}
</Dialog.Root>
