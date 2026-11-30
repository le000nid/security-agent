def unsafe_view(request):
    path = request.args.get("name")
    return open(path).read()
