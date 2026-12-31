ENTRY(_start)
SECTIONS {
  . = 0x100000;
  .text : { *(.text.start) *(.text*) }
  .rodata : { *(.rodata*) }
  .data : { *(.data*) }
  . = ALIGN(4096);
  .protected : { KEEP(*(.protected)) . = ALIGN(4096); }
  .bss : { *(.bss*) *(COMMON) }
  /DISCARD/ : { *(.note*) *(.eh_frame*) *(.comment) }
}
