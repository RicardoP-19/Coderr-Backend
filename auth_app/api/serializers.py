from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers

User = get_user_model()

class RegistrationSerializer(serializers.ModelSerializer):
    """
    Serializer for registering a new user.
    Validates the provided data (passwords, email) and
    creates a new User instance upon success.
    """
    repeated_password = serializers.CharField(write_only=True)
    type = serializers.ChoiceField(choices=['customer', 'business'], write_only=True, required=False)

    class Meta:
        model = User
        fields = ["username", "email", "password", "repeated_password", "type"]
        extra_kwargs = {"password": {"write_only": True}}

    def validate(self, attrs):
        if attrs["password"] != attrs["repeated_password"]:
            raise serializers.ValidationError({"password": "Passwords do not match"})
        validate_password(attrs["password"])
        return attrs

    def validate_email(self, value):
        if User.objects.filter(email__iexact=value).exists():
            raise serializers.ValidationError("Email is already taken")
        return value

    def create(self, validated_data):
        validated_data.pop("repeated_password")
        validated_data.pop("type", None)
        user = User(
            username=validated_data["username"],
            email=validated_data["email"],
        )
        user.set_password(validated_data["password"])
        user.save()
        return user


class LoginSerializer(serializers.Serializer):
    """
    Serializer for logging in a user.
    Validates email and password, and attaches the authenticated user
    to the validated data if successful.
    """
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True, trim_whitespace=False)

    def validate(self, attrs):
        email = attrs.get("email")
        password = attrs.get("password")

        try:
            user = User.objects.get(email__iexact=email)
        except User.DoesNotExist:
            raise serializers.ValidationError({"email": "No account found with this email"})

        if not user.is_active:
            raise serializers.ValidationError({"email": "This account is deactivated"})

        if not user.check_password(password):
            raise serializers.ValidationError({"password": "Incorrect password"})

        attrs["user"] = user
        return attrs