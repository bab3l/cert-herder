// htmx says nothing when it cannot fetch a search or the progress of a request. Without this script there is
// nothing that it fetches.
document.addEventListener("htmx:sendError", failed);
document.addEventListener("htmx:responseError", failed);
document.addEventListener("htmx:afterRequest", (event) => {
	if (event.detail.successful) document.getElementById("offline").hidden = true;
});

function failed(event) {
	document.getElementById("offline").hidden = false;
	// The progress is asked for again only after an answer, so it would stop here for good.
	const { elt, xhr } = event.detail;
	if (elt.id === "activity" && (xhr.status === 0 || xhr.status >= 500)) {
		setTimeout(() => htmx.trigger(elt, "retry"), 10000);
	}
}
