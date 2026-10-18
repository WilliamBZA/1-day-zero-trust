// OrderFlow shell behaviour: mobile sidebar drawer.
(() => {
	const Sidebar = document.getElementById("OfSidebar");
	const Toggle = document.getElementById("OfSidebarToggle");
	const Backdrop = document.getElementById("OfSidebarBackdrop");

	if (!Sidebar || !Toggle || !Backdrop) {
		return;
	}

	function SetOpen(isOpen) {
		Sidebar.classList.toggle("show", isOpen);
		Backdrop.hidden = !isOpen;
		Toggle.setAttribute("aria-expanded", String(isOpen));
	}

	Toggle.addEventListener("click", () => SetOpen(!Sidebar.classList.contains("show")));
	Backdrop.addEventListener("click", () => SetOpen(false));

	document.addEventListener("keydown", (event) => {
		if (event.key === "Escape") {
			SetOpen(false);
		}
	});

	window.addEventListener("resize", () => {
		if (window.innerWidth >= 992) {
			SetOpen(false);
		}
	});
})();
