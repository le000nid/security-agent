def safe_view(request):
    if request.args.get("name") != "guide":
        raise ValueError("not allowed")
    return open("/safe/guide.txt").read()
