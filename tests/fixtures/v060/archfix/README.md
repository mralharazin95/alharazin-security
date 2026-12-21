Synthetic, project-owned fixtures for tests/test_v060_archfix.py (architecture review 0.6.0, A1). The files under `planted/` are agent
CLI configuration a hostile pull request could add. They carry a `.fixture` suffix so no agent CLI ever loads them from this repository;
the test copies them under their real names into a throwaway git repository. The command they name does not exist and is never run:
the reviewer in the test is a fake CLI that only records its environment and the files it can see.
