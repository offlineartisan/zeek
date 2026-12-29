#
# @TEST-EXEC: zeek -b %INPUT >out
# @TEST-EXEC: btest-diff out

function repeat_str(s: string, n: count): string
	{
	local res = "";
	local chunk = s;
	local rem = n;
	while ( rem > 0 )
		{
		if ( rem % 2 == 1 )
			res = cat(res, chunk);
		rem = rem / 2;
		if ( rem > 0 )
			chunk = cat(chunk, chunk);
		}
	return res;
	}

event zeek_init()
{
	local a = "this is a string";
	local b = "this is a tring";
	local c = "this is a strings";
	local d = "this is a strink";
	
	print levenshtein_distance(a, b);
	print levenshtein_distance(b, a);

	print levenshtein_distance(a, c);
	print levenshtein_distance(c, a);

	print levenshtein_distance(a, d);
	print levenshtein_distance(d, a);

	print levenshtein_distance(d, "");
	print levenshtein_distance("", d);
	print levenshtein_distance("", "");
	print levenshtein_distance(d, d);

	print levenshtein_distance("kitten", "sitting");

	# Asymmetric lengths across 64-byte word boundary and embedded NUL/high bytes.
	local c70 = repeat_str("c", 70);
	print levenshtein_distance("ab", c70);
	print levenshtein_distance(c70, "ab");
	print levenshtein_distance("0123456789Z", "abcdefghij0123456789Y");
	print levenshtein_distance("abcdefghij0123456789Y", "0123456789Z");
	print levenshtein_distance("a\x00b\xff", "a\x00c\xfe");

	# 64-bit word boundaries and multi-word carry propagation.
	local a64 = repeat_str("a", 64);
	local a65 = repeat_str("a", 65);
	local a128 = repeat_str("a", 128);
	local b64 = repeat_str("b", 64);
	local c64 = repeat_str("c", 64);
	print levenshtein_distance(cat(a64, "b"), cat("b", a64));
	print levenshtein_distance(cat(a65, "b"), cat("b", a65));
	print levenshtein_distance(cat("x", a64, "y"), cat(a64, "z"));
	print levenshtein_distance(cat(a128, "b"), cat("b", a128));
	print levenshtein_distance(cat("x", a64, "y", b64), cat("z", a64, "w", b64));
	print levenshtein_distance(cat("ab", c64, "de"), cat("a", c64, "ef"));

	# Single-row DP fallback (> 4096 bytes after prefix/suffix trim).
	local a4097 = repeat_str("a", 4097);
	local b4097 = repeat_str("b", 4097);
	print levenshtein_distance(cat("xyz", a4097, "p"), cat(a4097, "q"));
	print levenshtein_distance(cat("x", a4097, "y"), cat("z", b4097, "w"));
}
