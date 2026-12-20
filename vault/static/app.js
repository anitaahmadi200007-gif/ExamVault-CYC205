"use strict";
const firstTick = performance.now();
const serverNow = () =>
  +document.body.dataset.time +
  Math.floor((performance.now() - firstTick) / 1000);
const timeFormat = new Intl.DateTimeFormat("en-GB", {
  timeZone: "Asia/Karachi",
  day: "2-digit",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});
const clock = document.querySelector("[data-clock]");
const counter = document.querySelector("[data-countdown]");
function updateTime() {
  if (clock)
    clock.textContent = timeFormat
      .format(new Date(serverNow() * 1000))
      .replace(",", " ·");
  if (!counter) return;
  const left = +counter.dataset.countdown - serverNow();
  if (left <= 0) {
    counter.textContent = "Refreshing…";
    window.location.reload();
    return;
  }
  const digits = (n) => String(n).padStart(2, "0");
  const parts = [
    Math.floor((left % 86400) / 3600),
    Math.floor((left % 3600) / 60),
    left % 60,
  ];
  counter.textContent =
    (left >= 86400 ? Math.floor(left / 86400) + "d " : "") +
    parts.map(digits).join(":");
}
updateTime();
setInterval(updateTime, 1000);
const menu = document.querySelector("#mobile");
function closeMenu() {
  document.body.classList.remove("expanded");
  menu?.setAttribute("aria-expanded", "false");
}
menu?.addEventListener("click", () => {
  const open = document.body.classList.toggle("expanded");
  menu.setAttribute("aria-expanded", String(open));
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeMenu();
});
document.addEventListener("click", (e) => {
  if (!e.target.closest("#sidebar, #mobile")) closeMenu();
});
document.querySelector("[data-show]")?.addEventListener("click", (e) => {
  const field = document.querySelector("input[name=password]");
  field.type = field.type === "password" ? "text" : "password";
  e.currentTarget.setAttribute(
    "aria-label",
    field.type === "password" ? "Show password" : "Hide password",
  );
});
document.querySelectorAll("form[data-confirm]").forEach((form) => {
  form.addEventListener("submit", (e) => {
    if (!window.confirm(form.dataset.confirm)) e.preventDefault();
  });
});
document
  .querySelector("[data-print]")
  ?.addEventListener("click", () => window.print());
const picker = document.querySelector(".drop input[type=file]");
picker?.addEventListener("change", () => {
  const file = picker.files[0];
  const text = document.querySelector("[data-filename]");
  text.textContent = file
    ? file.name + " · " + Math.ceil(file.size / 1024) + " KiB"
    : "";
  picker.setCustomValidity(
    file && file.size > 5 * 1024 * 1024 ? "Maximum file size: 5 MiB" : "",
  );
});
