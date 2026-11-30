/* Leaks are not the bug class this integration fuzzes for: turn LeakSanitizer off at build time
   (ASan's memory-safety checks and UBSan stay fully active). */
int __lsan_is_turned_off(void) { return 1; }
