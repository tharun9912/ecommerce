from django.shortcuts import render, redirect
from django.contrib.auth.models import User 
from django.views.generic import View
from django.http import HttpResponse
from django.contrib import messages
from django.template.loader import render_to_string
from .utils import generate_token
from django.utils.encoding import force_bytes, force_str
from django.utils.http import urlsafe_base64_encode, urlsafe_base64_decode
from django.core.mail import EmailMessage
from django.conf import settings
from django.contrib.auth import authenticate,login,logout 

def signup(request):
    if request.method == "POST":
        email = request.POST['email']
        password = request.POST["pass1"]
        confirm_password = request.POST["pass2"]

        if password != confirm_password:
            messages.warning(request, "Passwords do not match")
            return render(request, 'signup.html')

        try:
            if User.objects.get(username=email):
                messages.info(request, "Email is already taken")
                return render(request, 'signup.html')
        except User.DoesNotExist:
            pass

        user = User.objects.create_user(username=email, email=email, password=password)
        user.is_active = False
        user.save()

        # Send activation email
        email_subject = "Activate your account"
        message = render_to_string('activate.html', {
            'user': user,
            'domain': '127.0.0.1:8000',
            'uid': urlsafe_base64_encode(force_bytes(user.pk)),
            'token': generate_token.make_token(user)
        })

        email_message = EmailMessage(email_subject, message, settings.EMAIL_HOST_USER, [email])
        email_message.send(fail_silently=False)

        messages.success(request, "Activate the account by clicking the link in your email")
        return redirect('/authcart/login/')
    return render(request, "signup.html")


class ActivateAccountView(View):
    def get(self, request, uidb64, token):
        try:
            uid = force_str(urlsafe_base64_decode(uidb64))
            user = User.objects.get(pk=uid)
        except (TypeError, ValueError, OverflowError, User.DoesNotExist):
            user = None

        if user is not None and generate_token.check_token(user, token):
            user.is_active = True
            user.save()
            messages.info(request, "Account activated successfully")
            return redirect('/authcart/login/')
        else:
            messages.error(request, "Activation link is invalid")
            return render(request, 'activatefail.html')


def handlelogin(request):
    if(request.method=="POST"):
        username=request.POST['email']
        userpassword= request.POST['pass1']
        myuser=authenticate(username=username,password=userpassword)
        if myuser is not None:
            login(request,myuser)
            messages.success(request,"Login success")
            return redirect("/")
        else:
            messages.error(request,"invalid credentials")
            return redirect('/authcart/login')
    
    return render(request, "login.html")


def handlelogout(request):
    logout(request)
    messages.info(request,"Logout Success")
    return redirect('/authcart/login/')
