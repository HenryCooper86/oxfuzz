// The replay log of the Jazzer.js path-traversal finding, as a string literal
// for `include!`. The bug detector quotes the archive's bytes, line feeds and
// NUL bytes included, so the log is kept escaped rather than as a text file.
"\n\
INFO: Using generated seed: 1662313701\n\
INFO: using inputs from: /work/runs/01cc799c-39ea-46b1-9e67-2275d8d8e208/out/crash-ccbf15db71ccff2b0ba5f11e1eed46a53436e765\n\
(node:1) Warning: Accessing non-existent property 'default' of module exports inside circular dependency\n\
(Use `node --trace-warnings ...` to show where the warning was created)\n\
Dictionary: 4 entries\n\
INFO: Running with entropic power schedule (0xFF, 100).\n\
INFO: Seed: 1662313701\n\
INFO: Loaded 2 modules   (523 inline 8-bit counters): 512 [0xffff8456f010, 0xffff8456f210), 11 [0xffff480283e0, 0xffff480283eb), \n\
INFO: Loaded 2 PC tables (523 PCs): 512 [0x21fa4830,0x21fa6830), 11 [0x22136700,0x221367b0), \n\
unused_arg0_report_a_bug_if_you_see_this: Running 1 inputs 1 time(s) each.\n\
Running: /work/runs/01cc799c-39ea-46b1-9e67-2275d8d8e208/out/crash-ccbf15db71ccff2b0ba5f11e1eed46a53436e765\n\
==1== Path Traversal\n\
\x20   in normalize(): called with '/work/runs/01cc799c-39ea-46b1-9e67-2275d8d8e208/input/source-context/test/UT\t\x00\x03\u{fffd}ld\u{fffd}ldux\x0b\x00\x01\x04\u{fffd}\x03\x00\x00\x04d\x00\x00\x00PK\x03\x04\n\
\x00\x00\x00\x00\x00\u{fffd}k\u{fffd}V\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\n\
\x00\x1c\x00test/test/../../jaz_zerux\x0b\x00\x01\x04\u{fffd}\x03\x00\x00\x04d\x00\x00\x00PK\x03\x04\n\
\x00\x00\x00\x00\x00\u{fffd}k\u{fffd}V\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x11\x00\x1c\x00test/test/exampleUT\t\x00\x03\u{fffd}ld\u{fffd}ldux\x0b\x00\x01\x04\u{fffd}\x03\x00\x00\x04d\x00\x00\x00PK\x01\x02\x1e\x03\n\
\x00\x00\x00\x00\x00\u{fffd}k\u{fffd}V\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05\x00\x18\x00\x00\x00\x00\x00\x00\x00\x10\x00\u{fffd}A\x00\x00\x00\x00test/UT\x05\x00\x03\u{fffd}ldux\x0b\x00\x01\x04\u{fffd}\x03\x00\x00\x04d\x00\x00\x00PK\x01\x02\x1e\x03\n\
\x00\x00\x00/'\n\
\x20   at Object.join (node:path:1345:18)\n\
\x20   at /work/runs/01cc799c-39ea-46b1-9e67-2275d8d8e208/input/source-context/fuzz.js:35:10\n\
Executed /work/runs/01cc799c-39ea-46b1-9e67-2275d8d8e208/out/crash-ccbf15db71ccff2b0ba5f11e1eed46a53436e765 in 53 ms\n\
***\n\
*** NOTE: fuzzing was not performed, you have only\n\
***       executed the target code on a fixed set of inputs.\n\
***\n\
"
