{%
	// firewall4's own mocks stand for the router; firewall.json is the config
	include("./root/usr/share/firewall4/main.uc", {
		getenv: (name) => (name == 'ACTION' ? 'print' : null)
	});
%}
