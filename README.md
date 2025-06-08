This repository uses a script [written by flaskp](https://gist.github.com/flaksp/6fe1042e12b6b6908c5193c0d6c124a7#file-convert-py).

The modifications are:
* Specify the bitwarden json as the argument of convert.py.
* Fill out missing fields automatically.
  * Use `dummy-user` for missing usernames.
  * Use `dummy-password` for missing passwords.
  * Use `https://{NAME}.com` for missing uri.h
* Fill out missing fields automatically for secret notes.
