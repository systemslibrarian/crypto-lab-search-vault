def recover(oracle) -> dict[str, str]:
    info = oracle.info()
    queries = info["queries"]
    volumes = info["known_volumes"]
    overlaps = info["known_overlaps"]

    # What the server saw: one token and a list of document ids for each search.
    first = queries[0]
    print("queries in the log:", len(queries))
    print("the first token:", first["token"])
    print("its documents:", first["documents"])

    # What everybody knows about the 14 keywords.
    print("documents with 'audit':", volumes["audit"])
    print("documents with both 'audit' and 'breach':", overlaps["audit"]["breach"])

    # TODO: find out which keyword belongs to which token.
    # For now this gives the keywords to the tokens in the order of the list, which is only a guess.
    names = {}
    for query, keyword in zip(queries, volumes):
        names[query["token"]] = keyword
    return names
