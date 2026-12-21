Synthetic fixture for WP-S2 (untrusted-file handling). The tests copy `tree/` to a temporary directory and plant the special files
(FIFO, symlinks, swaps) there at run time: a FIFO or a symlink to a file outside the tree cannot be committed portably.
