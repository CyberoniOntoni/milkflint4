// the settings with app statistics on
export function cursor() {
	return { get: (config, section, option) => (option == 'apps' || option == 'enabled') ? '1' : null };
};
