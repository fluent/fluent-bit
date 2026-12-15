;; Filter for the ABI v1 JSON format used by tests/runtime/filter_wasm.c.
;;
;; It returns the input record unchanged, except when the byte at offset 6
;; of the record is 'b': then it returns a string that is not valid JSON.
;; With records shaped as {"k":"a"} and {"k":"b"} this gives a module whose
;; output is valid for the first one and invalid for the second one.
;;
;; Build: wat2wasm invalid_json_on_marker.wat \
;;            -o ../../data/wasm/invalid_json_on_marker.wasm
(module
  (memory (export "memory") 1)
  (data (i32.const 16) "invalid\00")
  (func (export "filter")
        (param i32 i32 i32 i32 i32 i32) (result i32)
    (if (result i32)
        (i32.eq (i32.load8_u (i32.add (local.get 4) (i32.const 6)))
                (i32.const 98))
      (then (i32.const 16))
      (else (local.get 4)))))
