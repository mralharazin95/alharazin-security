// Synthetic fixture: renders a name from the URL fragment.
window.addEventListener("message", (event) => {
  document.getElementById("out").innerHTML = event.data;
});
localStorage.setItem("seen", "1");
