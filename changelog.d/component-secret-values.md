### Changed: secrets made of several parts are masked part by part

- For a secret scanner result made of several parts (a key id and its secret key, for example), every part is now treated as a raw value: masked in the report, the SARIF file and the merge request report, and checked before anything is written or sent.
