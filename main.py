from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordRequestForm

from sqlmodel import SQLModel, Session, select

from datetime import datetime, timedelta

from database.session import engine, get_session
from models.patient import Patient
from models.blacklist import TokenBlacklist
from fastapi.security import OAuth2PasswordBearer
from datetime import timedelta, datetime

from models.user import (
    User,
    UserCreate,
    UserResponse,
    UserUpdate,

)
from models.patient import (
    Patient,
    PatientCreate,
    PatientResponse
)

from auth import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user,
    get_current_active_user,
    get_current_doctor,
    get_current_admin,
     create_password_reset_token,
     decode_access_token,
      generate_2fa_secret,
      verify_2fa_code
)


app = FastAPI(
    title="HealthTrack API",
    version="1.0.0"
)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

@app.on_event("startup")
def create_tables():
    SQLModel.metadata.create_all(engine)


@app.get("/")
def home():
    return {
        "message": "HealthTrack API Running"
    }




@app.post("/register", response_model=UserResponse, status_code=201)
def register_user(
    user_data: UserCreate,
    session: Session = Depends(get_session)
):
    # Check username
    existing_username = session.exec(
        select(User).where(User.username == user_data.username)
    ).first()

    if existing_username:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists"
        )

    # Check email
    existing_email = session.exec(
        select(User).where(User.email == user_data.email)
    ).first()

    if existing_email:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already exists"
        )

    # Create new user
    new_user = User(
        username=user_data.username,
        email=user_data.email,
        full_name=user_data.full_name,
        role=user_data.role,
        hashed_password=hash_password(user_data.password)
    )

    session.add(new_user)
    session.commit()
    session.refresh(new_user)

    return new_user


@app.post("/login")
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(get_session)
):

    user = session.exec(
        select(User).where(
            User.username == form_data.username
        )
    ).first()


    if not user:
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password"
        )


    if not verify_password(
        form_data.password,
        user.hashed_password
    ):

        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password"
        )


    access_token = create_access_token(
        data={
            "sub": user.username
        },
        expires_delta=timedelta(
            minutes=30
        )
    )


    user.last_login = datetime.utcnow()

    session.add(user)

    session.commit()


    return {
        "access_token": access_token,
        "token_type": "bearer"
    }

@app.post("/logout")
def logout_user(
    current_user: User = Depends(get_current_user)
):
    """
    Logout a user.
    The client is responsible for deleting the JWT token.
    """

    return {
        "message": f"Goodbye, {current_user.username}. Logout successful."
    }



@app.get("/profile")
def get_profile(
    current_user: User = Depends(get_current_active_user)
):

    return {
        "message": "Authenticated successfully",
        "username": current_user.username,
        "role": current_user.role
    }

@app.put("/users/me", response_model=UserResponse)
def update_current_user_profile(
    user_update: UserUpdate,
    current_user: User = Depends(get_current_active_user),
    session: Session = Depends(get_session)
):
    """
    Update the current user's profile.
    """

    if user_update.email is not None:
        current_user.email = user_update.email

    if user_update.full_name is not None:
        current_user.full_name = user_update.full_name

    current_user.updated_at = datetime.utcnow()

    session.add(current_user)
    session.commit()
    session.refresh(current_user)

    return current_user

@app.get("/users", response_model=list[UserResponse])
def list_users(
    skip: int = 0,
    limit: int = 10,
    role: str | None = None,
    current_user: User = Depends(get_current_admin),
    session: Session = Depends(get_session)
):
    statement = select(User)

    if role:
        statement = statement.where(User.role == role)

    statement = statement.offset(skip).limit(limit)

    users = session.exec(statement).all()

    return users

@app.get("/debug-users")
def debug_users(session: Session = Depends(get_session)):
    return session.exec(select(User)).all()

@app.post("/forgot-password")
def forgot_password(
    email: str,
    session: Session = Depends(get_session)
):
    # Find user by email
    user = session.exec(
        select(User).where(User.email == email)
    ).first()

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    # Generate reset token
    reset_token = create_password_reset_token(user.email)

    # Simulate sending email
    return {
        "message": "Password reset token generated",
        "reset_token": reset_token
    }


@app.post("/reset-password")
def reset_password(
    token: str,
    new_password: str,
    session: Session = Depends(get_session)
):
    # Decode the reset token
    payload = decode_access_token(token)

    email = payload.get("sub")

    if email is None:
        raise HTTPException(
            status_code=400,
            detail="Invalid reset token"
        )

    # Find the user
    user = session.exec(
        select(User).where(User.email == email)
    ).first()

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    # Hash the new password
    user.hashed_password = hash_password(new_password)

    # Save changes
    session.add(user)
    session.commit()

    return {
        "message": "Password reset successfully"
    }

@app.post("/patients", response_model=PatientResponse)
def create_patient(
    patient_data: PatientCreate,
    current_user: User = Depends(get_current_doctor),
    session: Session = Depends(get_session)
):
    patient = Patient(
        user_id=patient_data.user_id,
        doctor_id=patient_data.doctor_id,
        medical_history=patient_data.medical_history
    )

    session.add(patient)
    session.commit()
    session.refresh(patient)

    return patient

@app.get("/patients", response_model=list[PatientResponse])
def get_all_patients(
    current_user: User = Depends(get_current_doctor),
    session: Session = Depends(get_session)
):
    patients = session.exec(select(Patient)).all()
    return patients


@app.get("/patients/{patient_id}", response_model=PatientResponse)
def get_patient(
    patient_id: int,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session)
):
    patient = session.get(Patient, patient_id)

    if not patient:
        raise HTTPException(
            status_code=404,
            detail="Patient not found"
        )

    # Admin can view everything
    if current_user.role == "admin":
        return patient

    # Assigned doctor can view
    if current_user.role == "doctor" and patient.doctor_id == current_user.id:
        return patient

    # Patient can view their own record
    if current_user.role == "patient" and patient.user_id == current_user.id:
        return patient

    raise HTTPException(
        status_code=403,
        detail="Access denied"
    )

@app.post("/logout")
def logout_user(
    token: str = Depends(oauth2_scheme),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session)
):
    blacklist_entry = TokenBlacklist(
        token=token,
        expires_at=datetime.utcnow() + timedelta(minutes=30)
    )

    session.add(blacklist_entry)
    session.commit()

    return {
        "message": "Successfully logged out"
    }

@app.post("/users/enable-2fa")
def enable_2fa(
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session)
):
    """Enable two-factor authentication."""

    # Generate a secret
    secret = generate_2fa_secret()

    # Save it
    current_user.two_factor_secret = secret
    current_user.two_factor_enabled = False

    session.add(current_user)
    session.commit()

    return {
        "message": "2FA secret generated",
        "secret": secret
    }

@app.post("/users/verify-2fa")
def verify_2fa(
    code: str,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session)
):
    """Verify the 2FA code."""

    if not current_user.two_factor_secret:
        raise HTTPException(
            status_code=400,
            detail="2FA has not been enabled."
        )

    if not verify_2fa_code(current_user.two_factor_secret, code):
        raise HTTPException(
            status_code=400,
            detail="Invalid verification code."
        )

    current_user.two_factor_enabled = True

    session.add(current_user)
    session.commit()

    return {
        "message": "2FA enabled successfully"
    }

@app.post("/login-2fa")
def login_with_2fa(
    username: str,
    password: str,
    code: str,
    session: Session = Depends(get_session)
):
    """Login with username, password and 2FA code."""

    user = session.exec(
        select(User).where(User.username == username)
    ).first()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    if not verify_password(password, user.hashed_password):
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    if user.two_factor_enabled:

        if not verify_2fa_code(user.two_factor_secret, code):
            raise HTTPException(
                status_code=401,
                detail="Invalid 2FA code"
            )

    access_token = create_access_token(
        data={"sub": user.username}
    )

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }