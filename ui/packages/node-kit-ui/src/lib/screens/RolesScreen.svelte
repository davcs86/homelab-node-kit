<script lang="ts" module>
	/** Read-only: roles are defined in code. */
	export type RolesScreenProps = { roles: { name: string; permissions: string[] }[] };
</script>

<script lang="ts">
	import { Badge } from '../components/badge/index.js';
	import { PageHeader } from '../components/page-header/index.js';
	import * as Table from '../components/table/index.js';

	let { roles }: RolesScreenProps = $props();
</script>

<section class="flex flex-col gap-6">
	<PageHeader title="Roles" description="Roles are defined in code; this list is read-only." />
	{#if roles.length === 0}
		<p class="text-muted-foreground">No roles are defined.</p>
	{:else}
		<Table.Root label="Roles">
			<Table.Caption class="sr-only">Roles and their permissions</Table.Caption>
			<Table.Header>
				<Table.Row>
					<Table.Head>Role</Table.Head>
					<Table.Head>Permissions</Table.Head>
				</Table.Row>
			</Table.Header>
			<Table.Body>
				{#each roles as role (role.name)}
					<Table.Row>
						<Table.Head scope="row" class="font-medium text-foreground">{role.name}</Table.Head>
						<Table.Cell>
							<ul class="flex flex-wrap gap-1">
								{#each role.permissions as permission (permission)}
									<li><Badge variant="outline">{permission}</Badge></li>
								{/each}
							</ul>
						</Table.Cell>
					</Table.Row>
				{/each}
			</Table.Body>
		</Table.Root>
	{/if}
</section>
