document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-toggle]").forEach(button => {
    button.addEventListener("click", () => {
      const input = document.getElementById(button.dataset.toggle);
      if (!input) return;
      input.type = input.type === "password" ? "text" : "password";
      button.textContent = input.type === "password" ? "Show" : "Hide";
    });
  });

  [["encrypt-file", "encrypt-file-name"], ["decrypt-file", "decrypt-file-name"]].forEach(([inputId, labelId]) => {
    const input = document.getElementById(inputId);
    const label = document.getElementById(labelId);
    if (input && label) {
      input.addEventListener("change", () => {
        label.textContent = input.files.length ? input.files[0].name : "No file selected";
      });
    }
  });

  const encryptForm = document.querySelector('form[action$="/encrypt"]');
  if (encryptForm) {
    encryptForm.addEventListener("submit", event => {
      const p1 = document.getElementById("encrypt-password").value;
      const p2 = document.getElementById("confirm-password").value;
      if (p1 !== p2) {
        event.preventDefault();
        alert("The password and confirmation do not match.");
      }
    });
  }
});
