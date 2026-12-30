# iPhone test checklist

Use an iPhone with iOS 18.4 or later, the deployed HTTPS site, and fake data.

## Install and set up
- [ ] Safari: Share → Add to Home Screen. The icon and the name "Vault" are correct.
- [ ] Open from the icon: full screen, no Safari toolbar, nothing under the notch or home indicator.
- [ ] "Crear mi bóveda" asks for Face ID, possibly twice, and finishes.
- [ ] The recovery code is shown once. Write it down.

## Entries
- [ ] Add an entry using "Generar". Edit it. Delete it: the confirmation appears inside the page.
- [ ] Search finds names while locked and unlocked, ignoring accents and capitals.
- [ ] Tapping a field does not zoom the page.
- [ ] "Mostrar" hides the value again after 15 seconds.
- [ ] "Copiar" shows the clipboard warning, and pasting in Notes gives the right value.

## Quick add
- [ ] While locked, "Añadir sin desbloquear" saves without Face ID. The entry shows "pendiente".
- [ ] After unlocking, it can be read, and "Convertir ahora" removes "pendiente".

## Locking
- [ ] "Bloquear" locks. So does 60 seconds without touching the screen.
- [ ] Show a value, switch to another app and return: the vault is locked and the value is gone.
- [ ] Do the same by turning the screen off.
- [ ] Cancel Face ID: a clear message appears and the vault stays locked.

## Unlock methods
- [ ] Unlock with the recovery code. A code with a typo is rejected.
- [ ] Add a second passkey and unlock with it. Remove the first one.
- [ ] With one passkey and no recovery code, removing the passkey is refused.

## Backups
- [ ] Export to Files. Open the JSON: no entry names or values are readable.
- [ ] Import it into the same vault: nothing is duplicated.
- [ ] Delete the app, reinstall it and restore the backup with Face ID.
- [ ] Repeat, restoring with the recovery code.

## Offline and updates
- [ ] In airplane mode, close and reopen the app: it opens, unlocks and saves.
- [ ] Publish a small visible change after `make check`. Open the app twice: the change appears and the data is intact.
