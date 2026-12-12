set(UNIT_TESTS_FILES
  protobuf.c
  variant_depth.c
  decoding.c
  basic.c
  span.c
  status.c
  opentelemetry.c
  )

set(CTR_TESTS_DATA_PATH "${CMAKE_CURRENT_SOURCE_DIR}/data")
configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/ctr_tests_config.h.in"
  "${CMAKE_CURRENT_BINARY_DIR}/ctr_tests_config.h"
  )

# Prepare list of unit tests
foreach(source_file ${UNIT_TESTS_FILES})
  get_filename_component(source_file_we ${source_file} NAME_WE)
  set(source_file_we ctr-test-${source_file_we})

  add_executable(
    ${source_file_we}
    ${source_file}
    )

  target_link_libraries(${source_file_we} ctraces-static)

if(NOT CTR_SYSTEM_WINDOWS)
  target_link_libraries(${source_file_we} pthread)
endif()

  add_test(NAME ${source_file_we}
    COMMAND ${CMAKE_BINARY_DIR}/tests/${source_file_we}
    WORKING_DIRECTORY ${CMAKE_HOME_DIRECTORY}/tests)
  set_tests_properties(${source_file_we} PROPERTIES LABELS "internal")
endforeach()

# Fault injection stays in the test executable and needs GNU-compatible wrapping.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_definitions(ctr-test-status PRIVATE CTR_TEST_ALLOC_WRAP)
  target_link_options(ctr-test-status PRIVATE "-Wl,--wrap=malloc" "-Wl,--wrap=calloc")
  target_compile_definitions(ctr-test-decoding PRIVATE CTR_TEST_ALLOC_WRAP)
  target_link_options(ctr-test-decoding PRIVATE
    "-Wl,--wrap=malloc" "-Wl,--wrap=calloc" "-Wl,--wrap=realloc")
endif()
