ThisBuild / scalaVersion := "2.13.12"
ThisBuild / organization := "io.example"
ThisBuild / version      := "0.9.2"

lazy val root = (project in file("."))
  .settings(
    name := "id-gateway",
    libraryDependencies ++= Seq(
      "com.typesafe.akka"  %% "akka-http"       % "10.5.3",
      "com.typesafe.akka"  %% "akka-stream"     % "2.8.5",
      "io.circe"           %% "circe-generic"   % "0.14.6",
      "ch.qos.logback"     %  "logback-classic" % "1.4.14",
      "de.mkammerer"       %  "argon2-jvm"      % "2.11",
      "org.scalatest"      %% "scalatest"       % "3.2.17" % Test
    ),
    scalacOptions ++= Seq("-deprecation", "-feature", "-Xlint")
  )
