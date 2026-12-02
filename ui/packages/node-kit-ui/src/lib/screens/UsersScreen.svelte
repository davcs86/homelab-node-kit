<script lang="ts" module>
	export type UsersScreenProps = {
		users: { id: string; username: string; roles: string[]; disabled: boolean }[];
		/** Every role a user can be given. */
		roles: string[];
		/** Each error shows with its action: create and reset in their dialogs, assign and revoke in the roles dialog. */
		createError?: string;
		disableError?: string;
		enableError?: string;
		assignError?: string;
		revokeError?: string;
		resetPasswordError?: string;
		/** The last disable or role revocation was refused: no enabled user would be left to manage users. */
		lockedOut?: boolean;
		busy?: boolean;
		/** Set false when a create starts and true when it succeeds; true closes and clears the form. */
		created?: boolean;
		/** False when every user signs in through single sign-on: no creating, password reset or role editing. */
		localAccounts?: boolean;
		/** Set false when a reset starts and true when it succeeds; true closes and clears the form. */
		passwordReset?: boolean;
		onCreate: (user: { username: string; password: string; roles: string[] }) => void;
		onDisable: (id: string) => void;
		onEnable: (id: string) => void;
		onAssign: (grant: { id: string; role: string }) => void;
		onRevoke: (grant: { id: string; role: string }) => void;
		onResetPassword: (reset: { id: string; password: string }) => void;
	};
</script>

<script lang="ts">
	import * as Alert from '../components/alert/index.js';
	import { Badge } from '../components/badge/index.js';
	import { Button } from '../components/button/index.js';
	import * as Dialog from '../components/dialog/index.js';
	import { Field } from '../components/field/index.js';
	import { Input } from '../components/input/index.js';
	import { PageHeader } from '../components/page-header/index.js';
	import { Spinner } from '../components/spinner/index.js';
	import * as Table from '../components/table/index.js';

	type User = UsersScreenProps['users'][number];

	let {
		users,
		roles,
		createError,
		disableError,
		enableError,
		assignError,
		revokeError,
		resetPasswordError,
		lockedOut = false,
		busy = false,
		created = false,
		localAccounts = true,
		passwordReset = false,
		onCreate,
		onDisable,
		onEnable,
		onAssign,
		onRevoke,
		onResetPassword
	}: UsersScreenProps = $props();

	const MISMATCH = 'The two passwords do not match.';
	const LOCKED_OUT =
		'That change would leave no one able to manage users. Give another user that permission first.';
	const checkboxRow = 'flex min-h-11 items-center gap-3';
	const checkbox = 'size-4 accent-primary';

	let rolesForId = $state<string | null>(null);
	const rolesFor = $derived(users.find((u) => u.id === rolesForId) ?? null);

	let resetFor = $state<User | null>(null);
	let resetPassword = $state('');
	let resetRepeat = $state('');
	let resetMismatch = $state(false);

	let creating = $state(false);
	let newUsername = $state('');
	let newPassword = $state('');
	let newRepeat = $state('');
	let newRoles = $state<string[]>([]);
	let newMismatch = $state(false);

	$effect(() => {
		if (created) {
			creating = false;
			clearCreate();
		}
	});

	$effect(() => {
		if (passwordReset) resetFor = null;
	});

	// Passwords leave state whenever their dialog closes: success, Escape or the close button.
	$effect(() => {
		if (!creating) newPassword = newRepeat = '';
	});

	$effect(() => {
		if (resetFor === null) resetPassword = resetRepeat = '';
	});

	function clearCreate() {
		newUsername = '';
		newRoles = [];
		newMismatch = false;
	}

	function openCreate() {
		clearCreate();
		creating = true;
	}

	function submitCreate(event: SubmitEvent) {
		event.preventDefault();
		newMismatch = newPassword !== newRepeat;
		if (newMismatch || busy) return;
		onCreate({ username: newUsername, password: newPassword, roles: [...newRoles] });
	}

	function openReset(user: User) {
		resetMismatch = false;
		resetFor = user;
	}

	function submitReset(event: SubmitEvent) {
		event.preventDefault();
		resetMismatch = resetPassword !== resetRepeat;
		if (resetMismatch || busy || !resetFor) return;
		onResetPassword({ id: resetFor.id, password: resetPassword });
	}

	function toggleRole(box: HTMLInputElement, user: User, role: string) {
		const has = user.roles.includes(role);
		// The users prop is the only source of truth; a box shows a role only once the app confirms it.
		box.checked = has;
		(has ? onRevoke : onAssign)({ id: user.id, role });
	}
</script>

{#snippet errorAlert(messages: (string | undefined)[])}
	{#each messages.filter(Boolean) as message (message)}
		<Alert.Root variant="destructive">
			<Alert.Description>{message}</Alert.Description>
		</Alert.Root>
	{/each}
{/snippet}

<section class="flex flex-col gap-6" aria-busy={busy}>
	<PageHeader title="Users">
		{#snippet actions()}
			{#if busy}<Spinner label="Working" />{/if}
			{#if localAccounts}<Button disabled={busy} onclick={openCreate}>Add user</Button>{/if}
		{/snippet}
	</PageHeader>
	{@render errorAlert([
		disableError,
		enableError,
		lockedOut && rolesFor === null ? LOCKED_OUT : undefined
	])}
	{#if users.length === 0}
		<p class="text-muted-foreground">No users yet.</p>
	{:else}
		<Table.Root label="Users">
			<Table.Caption class="sr-only">Users</Table.Caption>
			<Table.Header>
				<Table.Row>
					<Table.Head>Username</Table.Head>
					<Table.Head>Roles</Table.Head>
					<Table.Head>Status</Table.Head>
					<Table.Head><span class="sr-only">Actions</span></Table.Head>
				</Table.Row>
			</Table.Header>
			<Table.Body>
				{#each users as user (user.id)}
					<Table.Row>
						<Table.Head scope="row" class="font-medium text-foreground">{user.username}</Table.Head>
						<Table.Cell>
							<ul class="flex flex-wrap gap-1">
								{#each user.roles as role (role)}
									<li><Badge variant="secondary">{role}</Badge></li>
								{/each}
							</ul>
						</Table.Cell>
						<Table.Cell>
							<Badge variant={user.disabled ? 'outline' : 'default'}>
								{user.disabled ? 'Disabled' : 'Active'}
							</Badge>
						</Table.Cell>
						<Table.Cell>
							<div class="flex flex-wrap justify-end gap-1">
								{#if localAccounts}
									<Button
										variant="ghost"
										size="sm"
										disabled={busy}
										aria-label="Edit roles for {user.username}"
										onclick={() => (rolesForId = user.id)}
									>
										Roles
									</Button>
									<Button
										variant="ghost"
										size="sm"
										disabled={busy}
										aria-label="Reset password for {user.username}"
										onclick={() => openReset(user)}
									>
										Reset password
									</Button>
								{/if}
								{#if user.disabled}
									<Button
										variant="outline"
										size="sm"
										disabled={busy}
										aria-label="Enable {user.username}"
										onclick={() => onEnable(user.id)}
									>
										Enable
									</Button>
								{:else}
									<Button
										variant="outline"
										size="sm"
										disabled={busy}
										aria-label="Disable {user.username}"
										onclick={() => onDisable(user.id)}
									>
										Disable
									</Button>
								{/if}
							</div>
						</Table.Cell>
					</Table.Row>
				{/each}
			</Table.Body>
		</Table.Root>
	{/if}
</section>

<Dialog.Root bind:open={creating}>
	<Dialog.Content>
		<Dialog.Header>
			<Dialog.Title>Add user</Dialog.Title>
		</Dialog.Header>
		{@render errorAlert([createError])}
		<form class="flex flex-col gap-4" onsubmit={submitCreate}>
			<Field label="Username">
				{#snippet children(control)}
					<Input
						{...control}
						name="username"
						autocomplete="off"
						autocapitalize="none"
						spellcheck={false}
						required
						bind:value={newUsername}
					/>
				{/snippet}
			</Field>
			<Field label="Password">
				{#snippet children(control)}
					<Input
						{...control}
						name="password"
						type="password"
						autocomplete="new-password"
						required
						bind:value={newPassword}
					/>
				{/snippet}
			</Field>
			<Field label="Repeat the password" error={newMismatch ? MISMATCH : undefined}>
				{#snippet children(control)}
					<Input
						{...control}
						name="repeat-password"
						type="password"
						autocomplete="new-password"
						required
						bind:value={newRepeat}
					/>
				{/snippet}
			</Field>
			<fieldset class="flex flex-col">
				<legend class="pb-1 text-sm font-medium">Roles</legend>
				{#each roles as role (role)}
					<label class={checkboxRow}>
						<input type="checkbox" class={checkbox} value={role} bind:group={newRoles} />
						{role}
					</label>
				{/each}
			</fieldset>
			<Dialog.Footer>
				<Button type="submit" disabled={busy}>Create user</Button>
			</Dialog.Footer>
		</form>
	</Dialog.Content>
</Dialog.Root>

<Dialog.Root
	open={rolesFor !== null}
	onOpenChange={(open) => {
		if (!open) rolesForId = null;
	}}
>
	{#if rolesFor}
		{@const user = rolesFor}
		<Dialog.Content>
			<Dialog.Header>
				<Dialog.Title>Roles for {user.username}</Dialog.Title>
				<Dialog.Description>Each change is saved when you make it.</Dialog.Description>
			</Dialog.Header>
			{@render errorAlert([assignError, revokeError, lockedOut ? LOCKED_OUT : undefined])}
			<fieldset class="flex flex-col">
				<legend class="sr-only">Roles</legend>
				{#each roles as role (role)}
					<label class={checkboxRow}>
						<input
							type="checkbox"
							class={checkbox}
							checked={user.roles.includes(role)}
							disabled={busy}
							onchange={(e) => toggleRole(e.currentTarget, user, role)}
						/>
						{role}
					</label>
				{/each}
			</fieldset>
		</Dialog.Content>
	{/if}
</Dialog.Root>

<Dialog.Root
	open={resetFor !== null}
	onOpenChange={(open) => {
		if (!open) resetFor = null;
	}}
>
	{#if resetFor}
		<Dialog.Content>
			<Dialog.Header>
				<Dialog.Title>Reset password for {resetFor.username}</Dialog.Title>
			</Dialog.Header>
			{@render errorAlert([resetPasswordError])}
			<form class="flex flex-col gap-4" onsubmit={submitReset}>
				<Field label="New password">
					{#snippet children(control)}
						<Input
							{...control}
							name="new-password"
							type="password"
							autocomplete="new-password"
							required
							bind:value={resetPassword}
						/>
					{/snippet}
				</Field>
				<Field label="Repeat the new password" error={resetMismatch ? MISMATCH : undefined}>
					{#snippet children(control)}
						<Input
							{...control}
							name="repeat-password"
							type="password"
							autocomplete="new-password"
							required
							bind:value={resetRepeat}
						/>
					{/snippet}
				</Field>
				<Dialog.Footer>
					<Button type="submit" disabled={busy}>Reset password</Button>
				</Dialog.Footer>
			</form>
		</Dialog.Content>
	{/if}
</Dialog.Root>
