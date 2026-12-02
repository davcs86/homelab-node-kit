import { onTestFinished } from 'vitest';
import {
	render,
	type Component,
	type ComponentImport,
	type ComponentOptions
} from 'vitest-browser-svelte';

/** Renders a screen inside a `<main>`, where an app shell puts it. */
export async function renderInMain<C extends Component>(
	component: ComponentImport<C>,
	props: NonNullable<ComponentOptions<C>['props']>
) {
	const main = document.body.appendChild(document.createElement('main'));
	onTestFinished(() => main.remove());
	const options = { props, target: main } as ComponentOptions<C>;
	return render(component, options, { baseElement: document.body });
}
