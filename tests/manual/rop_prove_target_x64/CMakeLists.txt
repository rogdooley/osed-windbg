cmake_minimum_required(VERSION 3.29)
project(rop_prove_target_x64 C ASM_MASM)

if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "Configure this WinDbg validation target with MSVC -A x64.")
endif()

add_executable(rop_prove_target_x64 rop_prove_target_x64.c proof_gadgets.asm)
target_compile_definitions(rop_prove_target_x64 PRIVATE WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
target_compile_options(rop_prove_target_x64 PRIVATE /W4 /GS-)
target_link_options(rop_prove_target_x64 PRIVATE /DEBUG /DYNAMICBASE:NO /NXCOMPAT /INCREMENTAL:NO)
