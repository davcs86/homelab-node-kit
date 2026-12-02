<script lang="ts">
	import { DropdownMenu } from 'bits-ui';
	import ChevronDownIcon from '@lucide/svelte/icons/chevron-down';
	import LogOutIcon from '@lucide/svelte/icons/log-out';
	import type { Snippet } from 'svelte';
	import { buttonVariants } from '../button/index.js';

	let {
		appName,
		homeHref = '/',
		user = null,
		nav,
		actions,
		onSignOut,
		children
	}: {
		appName: string;
		homeHref?: string;
		/** The signed-in user; null hides the user menu. */
		user?: { username: string } | null;
		nav?: Snippet;
		actions?: Snippet;
		onSignOut?: () => void;
		children: Snippet;
	} = $props();
</script>

<a
	href="#main"
	class="sr-only rounded-lg bg-background px-3 py-2 text-foreground focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50"
>
	Skip to content
</a>
<div data-slot="app-shell" class="flex min-h-screen flex-col bg-background text-foreground">
	<header class="flex flex-wrap items-center gap-2 border-b px-4 py-2">
		<a href={homeHref} class="mr-4 text-base font-heading">{appName}</a>
		{#if nav}
			<nav aria-label="Main" class="flex flex-wrap items-center gap-1">{@render nav()}</nav>
		{/if}
		<div class="ml-auto flex items-center gap-1">
			{#if actions}{@render actions()}{/if}
			{#if user}
				<DropdownMenu.Root>
					<DropdownMenu.Trigger class={buttonVariants({ variant: 'ghost' })}>
						<span class="sr-only">Account menu for</span>
						{user.username}
						<ChevronDownIcon aria-hidden="true" />
					</DropdownMenu.Trigger>
					<DropdownMenu.Portal>
						<DropdownMenu.Content
							align="end"
							sideOffset={4}
							class="z-50 min-w-48 rounded-lg border bg-popover p-1 text-sm text-popover-foreground"
						>
							<DropdownMenu.Item
								class="flex min-h-11 cursor-default items-center gap-2 rounded-md px-3 -outline-offset-2 select-none data-highlighted:bg-accent data-highlighted:text-accent-foreground"
								onSelect={() => onSignOut?.()}
							>
								<LogOutIcon aria-hidden="true" class="size-4" />
								Sign out
							</DropdownMenu.Item>
						</DropdownMenu.Content>
					</DropdownMenu.Portal>
				</DropdownMenu.Root>
			{/if}
		</div>
	</header>
	<main id="main" tabindex="-1" class="mx-auto w-full max-w-5xl flex-1 px-4 py-6 outline-none">
		{@render children()}
	</main>
</div>
