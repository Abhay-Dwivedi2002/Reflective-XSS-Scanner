from django.shortcuts import render



def index(request):
    q = request.GET.get("q", "")
    return render(request ,"index.html",{"q": q})
