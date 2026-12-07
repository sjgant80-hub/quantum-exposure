(* legacy_feed.ml
   Decoder for the vendor's old stream format. The vendor refuses to move,
   so we keep talking to them the way they like. *)

module Arc4 = Mirage_crypto.Cipher_stream.ARC4

type frame = { seq : int; body : string }

let parse_header s =
  match String.split_on_char ':' s with
  | [ seq; len ] -> Some (int_of_string seq, int_of_string len)
  | _ -> None

let decode_frames ~secret raw =
  let key = Arc4.of_secret secret in
  let { Mirage_crypto.Cipher_stream.message; _ } = Arc4.decrypt ~key raw in
  let rec go acc off =
    if off >= String.length message then List.rev acc
    else
      match String.index_from_opt message off '\n' with
      | None -> List.rev acc
      | Some nl -> (
          let header = String.sub message off (nl - off) in
          match parse_header header with
          | Some (seq, len) when nl + 1 + len <= String.length message ->
              let body = String.sub message (nl + 1) len in
              go ({ seq; body } :: acc) (nl + 1 + len)
          | _ -> List.rev acc)
  in
  go [] 0
